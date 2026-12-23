# Kiro Crew 실행 호스트(L8, TF-IO, 2026-12-23 B1 결정). EC2 + SSM Run Command 설계는 그대로이고, 콘솔(H12~H14) 대신 여기서 만든다.
# PG Dev 의 VPC·private-app 서브넷·EKS 클러스터 SG 는 PG State 에서 읽기만 한다(references.tf). PG Infra 코드는 바꾸지 않는다.
#
# 여기서 만드는 것: IAM 역할·Instance Profile·인라인 정책, SSM 관리형 정책 연결, SG(인바운드 0, 443 만 나감),
#                   PG 클러스터 SG 의 인바운드 규칙 하나(TF-IO 소유), EC2·루트 EBS, SSM 실행 문서(kiro/ssm/document.yaml)
# 만들지 않는 것: Kiro 비밀 값, EKS access entry(H16), 설치(kiro/install.sh)·Kiro 로그인·/etc/incidentops/kiro.json(사람이 SSM 세션에서),
#                 인스턴스 시작·중지(콘솔/CLI)
#
# 권한(B1 + B2-1, 2026-12-23):
#   S3 GetObject  state/open/*, incidents/*     ListBucket 증거 버킷(조건 없음: 없는 키를 403 이 아니라 404 로 받아야
#                 approver.store.S3Store.get 이 "없음(None)" 으로 처리한다. Collector·L4·L5 와 같은 이유, V55)
#   AmazonSSMManagedInstanceCore(AWS 관리형, 결정 2): SSM 에이전트 등록·Run Command·Session Manager.
#                 이 정책에는 ssm:GetParameter(s) 가 리소스 * 로 들어 있다. 이 계정에서 IncidentOps 가 쓰는 Parameter 는 없고,
#                 다른 Parameter(PG 가 쓰는 값 포함)도 읽을 수 있게 되는 한계가 있다 → B1_KIRO_HOST_TF_PLAN §10
#   lambda:InvokeFunction        L5 함수 하나(이름으로 ARN 고정. 함수가 아직 없어도 정책은 유효하다)
#   secretsmanager:GetSecretValue Kiro Slack 비밀 하나(-?????? 접미사까지만). 값은 사용자가 콘솔에서 넣는다(State 에 없음)
#   EKS: IAM 권한이 아니라 access entry(아래) + AmazonEKSViewPolicy 를 parking-guardian 네임스페이스에만
# 없는 것: S3 쓰기·삭제, sts:AssumeRole, eks:*(IAM), 다른 Lambda·비밀, iam:PassRole
# B7 로 미룬 것: Kiro GitHub App 비밀 읽기. config_pr_enabled=false 인 동안 코드가 읽지 않는다(prepare·publish 가 막음, 조회는 지연)

locals {
  kiro_name = "${var.name_prefix}-kiro"
  # SSM 문서 원본은 저장소의 kiro/ssm/document.yaml 하나다. YAML 주석은 빼고 같은 내용을 JSON 으로 올린다(형식 차이로 인한 오류 방지)
  kiro_ssm_document_path    = "${path.module}/../../../kiro/ssm/document.yaml"
  kiro_ssm_document_name    = "${var.name_prefix}-kiro-run"
  kiro_ssm_document_content = jsonencode(yamldecode(file(local.kiro_ssm_document_path)))
  # L4 가 참조한다. Kiro 호스트를 끄면 빈 값(L4 는 enable_kiro_host 없이 켤 수 없다: variables.tf 검증)
  kiro_instance_id = var.enable_kiro_host ? aws_instance.kiro[0].id : ""

  kiro_policy = {
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ReadIncident"
        Effect = "Allow"
        Action = ["s3:GetObject"]
        Resource = [
          "${aws_s3_bucket.evidence.arn}/state/open/*",
          "${aws_s3_bucket.evidence.arn}/incidents/*",
        ]
      },
      {
        Sid      = "ListEvidenceBucket"
        Effect   = "Allow"
        Action   = ["s3:ListBucket"]
        Resource = [aws_s3_bucket.evidence.arn]
      },
      {
        # Kiro 가 부르는 유일한 Lambda: L5(register_report·execute). 한정자 없는 ARN 하나(별칭·버전 호출 불가)
        Sid      = "CallApprovalExecutorOnly"
        Effect   = "Allow"
        Action   = ["lambda:InvokeFunction"]
        Resource = ["arn:${local.partition}:lambda:${local.region}:${local.account_id}:function:${local.approval_executor_name}"]
      },
      {
        Sid      = "ReadOwnSecrets"
        Effect   = "Allow"
        Action   = ["secretsmanager:GetSecretValue"]
        Resource = [local.secret_arn.kiro_slack] # B7 에 kiro_github_app 추가
      },
    ]
  }
}

# AMI 는 변수로 고정한다(결정 4). 형식만이 아니라 실제로 Amazon 이 올린 AL2023 x86_64 이미지인지 plan 에서 확인한다
data "aws_ami" "kiro" {
  count  = var.enable_kiro_host ? 1 : 0
  owners = ["amazon"]
  filter {
    name   = "image-id"
    values = [var.kiro_ami_id]
  }
}

data "aws_iam_policy" "ssm_core" {
  count = var.enable_kiro_host ? 1 : 0
  name  = "AmazonSSMManagedInstanceCore"
}

resource "aws_iam_role" "kiro" {
  count       = var.enable_kiro_host ? 1 : 0
  name        = local.kiro_name
  description = "IncidentOps Kiro Crew host (EC2). No write, no AssumeRole"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_role_policy" "kiro" {
  count  = var.enable_kiro_host ? 1 : 0
  name   = "incidentops-kiro"
  role   = aws_iam_role.kiro[0].id
  policy = jsonencode(local.kiro_policy)
}

resource "aws_iam_role_policy_attachment" "kiro_ssm_core" {
  count      = var.enable_kiro_host ? 1 : 0
  role       = aws_iam_role.kiro[0].name
  policy_arn = data.aws_iam_policy.ssm_core[0].arn
}

resource "aws_iam_instance_profile" "kiro" {
  count = var.enable_kiro_host ? 1 : 0
  name  = local.kiro_name
  role  = aws_iam_role.kiro[0].name
}

# ---------------------------------------------------------------- 네트워크(규칙은 별도 리소스, network.tf 와 같은 방식)
resource "aws_security_group" "kiro" {
  count       = var.enable_kiro_host ? 1 : 0
  name        = local.kiro_name
  description = "IncidentOps Kiro host: no inbound, HTTPS out only"
  vpc_id      = local.pg_vpc_id

  tags = {
    Name = local.kiro_name
  }
}

# 나가는 HTTPS 만: SSM·S3·STS(NAT·Gateway Endpoint), EKS API(VPC 안), Kiro 설치·LLM, Slack·GitHub(B2 이후).
# 들어오는 규칙은 없다(접속은 SSM Session Manager 뿐). DNS(VPC Resolver)·시간 동기화(169.254.169.123)는 SG 와 무관하다.
resource "aws_vpc_security_group_egress_rule" "kiro_https" {
  count             = var.enable_kiro_host ? 1 : 0
  security_group_id = aws_security_group.kiro[0].id
  description       = "HTTPS out (SSM, AWS APIs, EKS API, Kiro, Slack, GitHub)"
  cidr_ipv4         = "0.0.0.0/0"
  ip_protocol       = "tcp"
  from_port         = 443
  to_port           = 443
}

# 교차 소유: 규칙은 TF-IO, 대상 SG 는 EKS 가 만들고 TF-PG 가 출력한다. Kiro 의 EKS view 조회(prepare)용.
# PG 를 지우기 전에 enable_kiro_host=false 로 이 규칙과 EC2 를 먼저 지운다(삭제 순서, B1_KIRO_HOST_TF_PLAN §6).
resource "aws_vpc_security_group_ingress_rule" "cluster_from_kiro" {
  count                        = var.enable_kiro_host ? 1 : 0
  security_group_id            = local.pg_cluster_sg_id
  description                  = "EKS API from IncidentOps Kiro host"
  referenced_security_group_id = aws_security_group.kiro[0].id
  ip_protocol                  = "tcp"
  from_port                    = 443
  to_port                      = 443
}

# ---------------------------------------------------------------- EC2
resource "aws_instance" "kiro" {
  count                       = var.enable_kiro_host ? 1 : 0
  ami                         = var.kiro_ami_id
  instance_type               = var.kiro_instance_type
  subnet_id                   = local.pg_private_subnet_ids[0] # private-app-a
  vpc_security_group_ids      = [aws_security_group.kiro[0].id]
  iam_instance_profile        = aws_iam_instance_profile.kiro[0].name
  associate_public_ip_address = false
  # key_name·user_data 없음: 접속은 SSM, 설치는 사람이 커밋 SHA 를 지정해 실행한다

  metadata_options {
    http_endpoint               = "enabled"
    http_tokens                 = "required" # IMDSv2 만
    http_put_response_hop_limit = 1          # 컨테이너 등 한 단계 너머에서 토큰을 못 받는다. kiro 사용자는 io-firewall 이 별도로 막는다
    instance_metadata_tags      = "disabled"
  }

  root_block_device {
    volume_type           = "gp3"
    volume_size           = var.kiro_root_volume_gib
    encrypted             = true # aws/ebs 기본 키
    delete_on_termination = true # Kiro 로그인 정보도 같이 지워진다(재구축 때 다시 로그인)
    tags = {
      Name = local.kiro_name
    }
  }

  tags = {
    Name = local.kiro_name
  }

  lifecycle {
    precondition {
      condition     = length(local.pg_private_subnet_ids) > 0
      error_message = "PG Dev network State 에 private_app_subnet_ids 가 없다(PG Dev 가 먼저 있어야 한다)."
    }
    precondition {
      # 표준 AL2023 이름은 al2023-ami-2023.<버전>-kernel-…, minimal 은 al2023-ami-minimal-… 이라 접두사로 함께 걸러진다
      condition     = data.aws_ami.kiro[0].architecture == "x86_64" && startswith(data.aws_ami.kiro[0].name, "al2023-ami-2023.")
      error_message = "kiro_ami_id 는 Amazon 이 올린 AL2023 표준(minimal 아님) x86_64 AMI 여야 한다."
    }
  }

  depends_on = [aws_iam_role_policy.kiro, aws_iam_role_policy_attachment.kiro_ssm_core]
}

# ---------------------------------------------------------------- SSM 실행 문서(결정 3). L4 는 이 이름을 직접 참조한다
resource "aws_ssm_document" "kiro_run" {
  count           = var.enable_kiro_host ? 1 : 0
  name            = local.kiro_ssm_document_name
  document_type   = "Command"
  document_format = "JSON"
  target_type     = "/AWS::EC2::Instance"
  content         = local.kiro_ssm_document_content

  lifecycle {
    # L4 는 DocumentVersion 을 지정하지 않는다(= $DEFAULT). 내용을 바꾼 뒤 기본 버전이 최신이 아니면 옛 문서가 실행된다
    postcondition {
      condition     = self.default_version == self.latest_version
      error_message = "SSM 문서 기본 버전이 최신 버전이 아니다. L4 가 검증하지 않은 옛 버전을 실행하게 된다."
    }
  }
}

# ---------------------------------------------------------------- EKS 접근(B2-1, 2026-12-23 결정 1: TF-IO 관리)
# Kiro 역할 → PG Dev 클러스터 읽기 전용. 범위는 parking-guardian 네임스페이스 하나(prepare 가 읽는 Deployment·ReplicaSet·Pod).
# 사용자 이름은 기본값(역할 세션 포함)을 둔다: Audit Log 에서 실행 주체를 구분한다(H16). kubernetes_groups 는 주지 않는다.
# 삭제 순서: PG cluster 보다 먼저(enable_kiro_host=false 로 함께 지워진다).
resource "aws_eks_access_entry" "kiro" {
  count         = var.enable_kiro_host ? 1 : 0
  cluster_name  = local.pg_cluster_name
  principal_arn = aws_iam_role.kiro[0].arn
  type          = "STANDARD"
}

resource "aws_eks_access_policy_association" "kiro_view" {
  count         = var.enable_kiro_host ? 1 : 0
  cluster_name  = local.pg_cluster_name
  principal_arn = aws_eks_access_entry.kiro[0].principal_arn
  policy_arn    = "arn:${local.partition}:eks::aws:cluster-access-policy/AmazonEKSViewPolicy"

  access_scope {
    type       = "namespace"
    namespaces = ["parking-guardian"]
  }
}
