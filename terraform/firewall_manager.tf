# Prerequisite: FMS delegated admin must be set in AWS Organizations before applying.
# Run: aws fms associate-admin-account --admin-account <ACCOUNT_ID>
#
# This policy enforces AWS Managed WAF rules on all ALBs across member accounts.

resource "aws_fms_policy" "waf_alb" {
  count                       = var.enable_firewall_manager ? 1 : 0
  name                        = "${var.environment}-org-waf-alb-policy"
  exclude_resource_tags       = false
  remediation_enabled         = true
  delete_all_policy_resources = false
  resource_type               = "AWS::ElasticLoadBalancingV2::LoadBalancer"

  security_service_policy_data {
    type = "WAFV2"
    managed_service_data = jsonencode({
      type          = "WAFV2"
      defaultAction = { type = "ALLOW" }
      preProcessRuleGroups = [
        {
          managedRuleGroupIdentifier = {
            vendorName           = "AWS"
            managedRuleGroupName = "AWSManagedRulesCommonRuleSet"
            version              = null
          }
          overrideAction = { type = "NONE" }
          ruleGroupArn   = null
          excludeRules   = []
          ruleGroupType  = "ManagedRuleGroup"
        }
      ]
      postProcessRuleGroups             = []
      overrideCustomerWebACLAssociation = false
      loggingConfiguration              = null
    })
  }
}

resource "aws_fms_policy" "waf_cloudfront" {
  count                       = var.enable_firewall_manager ? 1 : 0
  name                        = "${var.environment}-org-waf-cloudfront-policy"
  exclude_resource_tags       = false
  remediation_enabled         = true
  delete_all_policy_resources = false
  resource_type               = "AWS::CloudFront::Distribution"

  security_service_policy_data {
    type = "WAFV2"
    managed_service_data = jsonencode({
      type          = "WAFV2"
      defaultAction = { type = "ALLOW" }
      preProcessRuleGroups = [
        {
          managedRuleGroupIdentifier = {
            vendorName           = "AWS"
            managedRuleGroupName = "AWSManagedRulesKnownBadInputsRuleSet"
            version              = null
          }
          overrideAction = { type = "NONE" }
          ruleGroupArn   = null
          excludeRules   = []
          ruleGroupType  = "ManagedRuleGroup"
        }
      ]
      postProcessRuleGroups             = []
      overrideCustomerWebACLAssociation = false
      loggingConfiguration              = null
    })
  }
}
