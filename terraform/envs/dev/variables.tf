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
  description = "이벤트 처리 Lambda(L4). Agent Space, SSM 문서, Kiro EC2 가 준비된 뒤 켠다."
  type        = bool
  default     = false
}

variable "enable_approval_executor" {
  description = "승인 실행 Lambda(L5). PG Dev VPC·EKS 가 있어야 하고, Slack·GitHub App 정보가 필요하다."
  type        = bool
  default     = false
}

# ---------------------------------------------------------------- Secrets Manager 비밀 이름(CON). 값이 아니라 이름이다
variable "secret_names" {
  description = "IncidentOps 비밀의 Secrets Manager 이름. IAM 정책은 이름 뒤 6자리 접미사(-??????)까지만 허용한다."
  type = object({
    collector_token   = string # Alertmanager -> Collector Bearer. ESO 가 읽는다(I11)
    ops_agent_webhook = string # Ops Agent 웹훅 URL·서명 비밀. Collector 가 직접 읽는다
    slack_bot         = string # IncidentOps 봇 토큰. Collector·L4·L5 가 읽는다
    approver_app      = string # Approver GitHub App 키. L5 만 읽는다
  })
  default = {
    collector_token   = "incidentops/dev/collector-token"
    ops_agent_webhook = "incidentops/dev/ops-agent-webhook"
    slack_bot         = "incidentops/dev/slack-bot"
    approver_app      = "incidentops/dev/approver-app"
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

variable "ssm_document_name" {
  description = "Kiro 호출용 SSM 문서 이름(CON). ssm:SendCommand 리소스."
  type        = string
  default     = ""

  validation {
    condition     = !var.enable_event_handler || can(regex("^[A-Za-z0-9_.-]{3,128}$", var.ssm_document_name))
    error_message = "L4 를 켜려면 ssm_document_name 이 필요하다(SSM 문서를 먼저 만든다)."
  }
}

variable "kiro_instance_id" {
  description = "Kiro Crew EC2 인스턴스 ID(CON). ssm:SendCommand 대상."
  type        = string
  default     = ""

  validation {
    condition     = !var.enable_event_handler || can(regex("^i-[0-9a-f]{8,17}$", var.kiro_instance_id))
    error_message = "L4 를 켜려면 kiro_instance_id(i-…)가 필요하다(Kiro EC2 를 먼저 만든다)."
  }
}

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

variable "kiro_slack_bot_id" {
  description = "Kiro Crew Slack 앱의 봇 ID(B…). 보고서 작성자 확인."
  type        = string
  default     = ""

  validation {
    condition     = !var.enable_approval_executor || can(regex("^[A-Z0-9]{5,20}$", var.kiro_slack_bot_id))
    error_message = "L5 를 켜려면 kiro_slack_bot_id 가 필요하다."
  }
}

variable "config_repo" {
  description = "PR 병합 대상 Config 저장소(<owner>/<repo>)."
  type        = string
  default     = ""

  validation {
    condition     = !var.enable_approval_executor || can(regex("^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$", var.config_repo))
    error_message = "L5 를 켜려면 config_repo(<owner>/<repo>)가 필요하다."
  }
}

variable "kiro_github_login" {
  description = "Kiro GitHub App 이 만든 PR 의 작성자 login(<slug>[bot])."
  type        = string
  default     = ""

  validation {
    condition     = !var.enable_approval_executor || can(regex("^[A-Za-z0-9-]{1,80}\\[bot\\]$", var.kiro_github_login))
    error_message = "L5 를 켜려면 kiro_github_login(<slug>[bot])이 필요하다."
  }
}

variable "approval_executor_reserved_concurrency" {
  description = <<-EOT
    L5 예약 동시성. 기본 1(설계). 동시에 하나만 실행한다(중복 실행은 S3 선점으로도 막는다).
    0 이하·해제는 허용하지 않는다: 할당량이 부족해도 사용자 승인 없이 제한을 없애지 않는다(코드 변경이 필요).
    계정 동시성 할당량에서 설정 가능한지는 묶음 A 에서 확인한다(Lambda 는 예약하지 않은 동시성을 최소 100 남겨야 한다 [확인 필요]).
  EOT
  type        = number
  default     = 1

  validation {
    condition     = var.approval_executor_reserved_concurrency >= 1 && floor(var.approval_executor_reserved_concurrency) == var.approval_executor_reserved_concurrency
    error_message = "예약 동시성은 1 이상의 정수여야 한다(제거하려면 승인 후 코드를 바꾼다)."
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
