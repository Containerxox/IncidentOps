# L4·L5 의 EKS 접근(TF-IO, Kiro access entry 와 같은 관리 방식). access policy 는 연결하지 않는다:
# Kubernetes 권한은 그룹에 묶은 RBAC 만이다. L4 그룹에는 get·list 만, L5 그룹에만 pods delete 가 있다.
# 승인 수신기는 Kubernetes API 를 부르지 않으므로 access entry 도 RBAC 도 없다.

resource "aws_eks_access_entry" "event_handler" {
  count             = var.enable_event_handler ? 1 : 0
  cluster_name      = local.pg_cluster_name
  principal_arn     = aws_iam_role.event_handler[0].arn
  kubernetes_groups = ["incidentops-event-handler"]
  type              = "STANDARD"
}

resource "aws_eks_access_entry" "approval_executor" {
  count             = var.enable_approval_executor ? 1 : 0
  cluster_name      = local.pg_cluster_name
  principal_arn     = aws_iam_role.approval_executor[0].arn
  kubernetes_groups = ["incidentops-approval-executor"]
  type              = "STANDARD"
}
