# 입력값. 비밀값을 받는 변수는 없다(비밀은 Secrets Manager 이름만 받는다).
# 값 설명과 입력 방법은 terraform.tfvars.example 에 있다.

# ---------------------------------------------------------------- 공통
variable "aws_region" {
  description = "리전. Parking Guardian Dev 와 같아야 한다."
  type        = string
}

variable "pg_project_name" {
  description = "Parking Guardian 의 project_name. State 버킷 이름(<project_name>-tfstate-<계정 ID>)을 만드는 데만 쓴다(읽기 전용 참조)."
  type        = string
}

variable "name_prefix" {
  description = "IncidentOps 리소스 이름 접두사."
  type        = string
  default     = "incidentops-dev"

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,30}$", var.name_prefix))
    error_message = "name_prefix 는 소문자·숫자·하이픈 3~31자여야 한다."
  }
}

# ---------------------------------------------------------------- 구성 요소별 활성화
# 수동 구성(CON/EXT) 리소스가 준비되기 전에는 켜지 않는다. 필요한 입력이 비어 있으면 아래 검증이 plan 을 막는다.
# 끄면(false) 그 구성 요소의 리소스만 삭제된다. 증거 버킷과 로그 그룹은 끄는 대상이 아니다(유지).
variable "enable_collector" {
  description = "Collector 역할, Pod Identity 연결, 로그 스트림, ESO 인라인 정책(I11). ECR 은 이 스위치와 무관하게 상시 보존(P2). PG Dev 클러스터가 있어야 한다."
  type        = bool
  default     = false
}

variable "enable_event_handler" {
  description = "이벤트 처리 Lambda(L4)와 EventBridge 규칙(기본 비활성). Agent Space 와 PG Dev VPC·EKS 가 있어야 한다."
  type        = bool
  default     = false
}

variable "enable_kiro_host" {
  description = "Kiro Crew 실행 호스트(EC2·IAM·SG·클러스터 SG 규칙·SSM 문서, kiro_host.tf). PG Dev VPC·EKS 가 있어야 한다. Collector·L5 와 따로 켜고 끈다."
  type        = bool
  default     = false
}

variable "enable_approval_executor" {
  description = "승인 실행 Lambda(L5). PG Dev VPC·EKS 가 있어야 하고, Slack 승인자·봇 ID 가 필요하다."
  type        = bool
  default     = false
}

variable "enable_listener" {
  description = "승인 수신기의 Pod Identity 역할·연결. L5 와 PG Dev EKS 가 있어야 한다. ECR 저장소는 이 스위치와 무관하게 보존한다."
  type        = bool
  default     = false

  validation {
    condition     = !var.enable_listener || var.enable_approval_executor
    error_message = "수신기를 켜려면 enable_approval_executor = true 여야 한다(호출할 L5 가 있어야 한다)."
  }
}

variable "event_rule_enabled" {
  description = "DevOps Agent 조사 이벤트 규칙을 활성화한다. 기본 false(규칙은 만들되 DISABLED)."
  type        = bool
  default     = false
}

variable "test_workloads" {
  description = "실환경 시험(T7) 동안만 Pod 삭제 대상에 더하는 시험용 Deployment 이름. 기본 빈 목록. L4·L5 에 같은 값이 간다."
  type        = list(string)
  default     = []

  validation {
    condition = alltrue([for w in var.test_workloads :
      can(regex("^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$", w)) && !contains(["backend", "frontend", "inference-worker", "relay"], w)
    ])
    error_message = "test_workloads 는 실제 서비스가 아닌 Deployment 이름만 넣는다."
  }
}

# ---------------------------------------------------------------- Secrets Manager 비밀 이름(CON). 값이 아니라 이름이다
variable "secret_names" {
  description = "IncidentOps 비밀의 Secrets Manager 이름. IAM 정책은 이름 뒤 6자리 접미사(-??????)까지만 허용한다."
  type = object({
    collector_token   = string # Alertmanager -> Collector Bearer. ESO 가 읽는다(I11)
    ops_agent_webhook = string # Ops Agent 웹훅 URL·서명 비밀. Collector 가 직접 읽는다
    slack_bot         = string # IncidentOps 봇 토큰. Collector·L4·L5 가 읽는다
    listener_slack    = string # 승인 수신기 Slack 토큰 {"token","app_token"}. 수신기만 읽는다
    kiro_slack        = string # Kiro Crew Slack 봇·App-level 토큰 {"token","app_token"}. Kiro 호스트만 읽는다(B2, 값은 사용자가 콘솔에서)
  })
  default = {
    collector_token   = "incidentops/dev/collector-token"
    ops_agent_webhook = "incidentops/dev/ops-agent-webhook"
    slack_bot         = "incidentops/dev/slack-bot"
    listener_slack    = "incidentops/dev/listener-slack"
    kiro_slack        = "incidentops/dev/kiro-slack"
  }

  validation {
    condition     = alltrue([for n in values(var.secret_names) : can(regex("^incidentops/dev/[a-z0-9-]{1,64}$", n))])
    error_message = "비밀 이름은 incidentops/dev/<소문자·숫자·하이픈> 규칙을 따라야 한다(OWNERSHIP)."
  }
}

# ---------------------------------------------------------------- Slack(EXT). 비밀이 아닌 ID
variable "slack_channel_id" {
  description = "IncidentOps 채널 ID(C…). L4·L5 환경변수."
  type        = string
  default     = ""

  validation {
    condition     = (!var.enable_event_handler && !var.enable_approval_executor) || can(regex("^[A-Z0-9]{5,20}$", var.slack_channel_id))
    error_message = "L4 또는 L5 를 켜려면 slack_channel_id(Slack 채널 ID)가 필요하다."
  }
}

# ---------------------------------------------------------------- L4 입력(CON)
variable "agent_space_id" {
  description = "Ops Agent Agent Space ID. L4 환경변수와 aidevops:ListJournalRecords 리소스 ARN 에 쓴다."
  type        = string
  default     = ""

  validation {
    condition     = !var.enable_event_handler || can(regex("^[A-Za-z0-9_-]{1,128}$", var.agent_space_id))
    error_message = "L4 를 켜려면 agent_space_id 가 필요하다(Agent Space 를 먼저 만든다)."
  }
}

# ssm_document_name·kiro_instance_id 변수는 없앴다(2026-12-23 결정 6): kiro_host.tf 의 리소스를 직접 참조한다.

# ---------------------------------------------------------------- L5 입력(EXT)
variable "approver_slack_user_ids" {
  description = "Slack 승인자 사용자 ID 목록(U…/W…)."
  type        = list(string)
  default     = []

  validation {
    condition     = !var.enable_approval_executor || (length(var.approver_slack_user_ids) > 0 && alltrue([for u in var.approver_slack_user_ids : can(regex("^[UW][A-Z0-9]{4,19}$", u))]))
    error_message = "L5 를 켜려면 승인자 Slack 사용자 ID 가 하나 이상 필요하다."
  }
}

variable "approval_bot_id" {
  description = "IncidentOps Slack 봇의 bot_id(B…). L4 가 게시한 승인 요청만 L5 가 인정한다. 비밀이 아니다."
  type        = string
  default     = ""

  validation {
    condition     = (!var.enable_event_handler && !var.enable_approval_executor) || can(regex("^B[A-Z0-9]{4,19}$", var.approval_bot_id))
    error_message = "L4 또는 L5 를 켜려면 approval_bot_id(B…)가 필요하다."
  }
}

variable "approval_executor_timeout_seconds" {
  description = "L5 실행 제한 시간. 실행 선점 만료(approval_executor_stale_seconds)의 절반 이하여야 한다."
  type        = number
  default     = 120

  validation {
    condition     = var.approval_executor_timeout_seconds >= 30 && var.approval_executor_timeout_seconds <= 900
    error_message = "L5 제한 시간은 30~900초."
  }
}

variable "approval_executor_stale_seconds" {
  description = <<-EOT
    L5 실행 선점(inflight)이 만료됐다고 보는 시간(IO_STALE_SECONDS). 코드 기본 300, 최소 60.
    Lambda 가 아직 실행 중인데 선점이 만료되면 다른 요청이 같은 조치를 시작할 수 있다. 그래서 제한 시간의 2배 이상으로 강제한다.
  EOT
  type        = number
  default     = 300

  validation {
    condition     = var.approval_executor_stale_seconds >= 2 * var.approval_executor_timeout_seconds && var.approval_executor_stale_seconds >= 60
    error_message = "approval_executor_stale_seconds 는 L5 제한 시간의 2배 이상이고 60 이상이어야 한다."
  }
}

# ---------------------------------------------------------------- Collector(Pod Identity 대상)
variable "collector_namespace" {
  description = "Collector 네임스페이스(Argo 앱 incidentops 의 배포 대상)."
  type        = string
  default     = "monitoring"
}

variable "collector_service_account" {
  description = "Collector ServiceAccount 이름. Collector 매니페스트를 이 이름으로 만든다."
  type        = string
  default     = "incidentops-collector"
}

# ---------------------------------------------------------------- Lambda 배포 묶음
variable "lambda_package_dir" {
  description = "lambdas/build.sh 가 만든 ZIP 위치(이 폴더 기준 상대 경로)."
  type        = string
  default     = "../../../lambdas/dist"
}

# ---------------------------------------------------------------- 보존 기간 [가정]
variable "log_retention_days" {
  description = "로그 그룹 보존 기간(일). CloudWatch 가 허용하는 값만 쓴다."
  type = object({
    evidence_summary = number
    lambda           = number
  })
  default = {
    evidence_summary = 30
    lambda           = 14
  }

  validation {
    condition     = alltrue([for d in values(var.log_retention_days) : contains([1, 3, 5, 7, 14, 30, 60, 90, 120, 150, 180, 365], d)])
    error_message = "보존 기간은 CloudWatch 허용 값(1,3,5,7,14,30,60,90,120,150,180,365) 중 하나."
  }
}

# ---------------------------------------------------------------- Kiro 호스트(kiro_host.tf)
variable "kiro_ami_id" {
  description = "Kiro EC2 AMI(Amazon Linux 2023 표준 x86_64). 고정값(결정 4): 바꿀 때만 인스턴스가 교체된다. 조회: SSM 공개 파라미터 /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64"
  type        = string
  default     = ""

  validation {
    condition     = !var.enable_kiro_host || can(regex("^ami-[0-9a-f]{8,17}$", var.kiro_ami_id))
    error_message = "Kiro 호스트를 켜려면 kiro_ami_id(ami-…)가 필요하다."
  }
}

variable "kiro_instance_type" {
  description = "Kiro EC2 타입. 기본 m7i-flex.large(8GiB, D14). 메모리가 부족하면 xlarge(16GiB)만 허용한다(L8 결정 4, vCPU 쿼터 16)."
  type        = string
  default     = "m7i-flex.large"

  validation {
    condition     = contains(["m7i-flex.large", "m7i-flex.xlarge"], var.kiro_instance_type)
    error_message = "kiro_instance_type 은 m7i-flex.large 또는 m7i-flex.xlarge 만 허용한다."
  }
}

variable "kiro_root_volume_gib" {
  description = "Kiro EC2 루트 EBS(gp3, 암호화) 크기 GiB. AL2023 기본 8GiB 로는 Kiro CLI·Crew·Python 설치가 빠듯하다 [추정]."
  type        = number
  default     = 20

  validation {
    condition     = var.kiro_root_volume_gib >= 10 && var.kiro_root_volume_gib <= 50 && floor(var.kiro_root_volume_gib) == var.kiro_root_volume_gib
    error_message = "kiro_root_volume_gib 는 10~50 사이 정수."
  }
}
