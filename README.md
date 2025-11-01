# 🚀 AWS Self-Defending Security Automation 🔐

Most systems wait to be attacked — this one doesn’t.

This project is a **fully automated, serverless security response system** built entirely on AWS.  
It detects suspicious EC2 activity, isolates affected instances, rotates exposed secrets, and alerts the team — all in **real time** ⚡

---

## ⚙️ Architecture Overview

**Services Used:**
- ☁️ **CloudTrail** → Tracks all API events  
- 🧭 **EventBridge** → Flags suspicious activities  
- 🧠 **Lambda** → Takes automated action  
- 🔐 **Secrets Manager** → Rotates secrets instantly  
- 📢 **SNS + CloudWatch** → Alerts & visibility  

(Upload your architecture diagram to `architecture/architecture-diagram.png`)

---

## 🧩 How It Works

1. **CloudTrail** captures every API call.
2. **EventBridge** filters risky events (e.g., `AuthorizeSecurityGroupIngress`, `GetSecretValue`).
3. **Lambda** automatically:
   - Isolates EC2 instances in a **quarantine security group**  
   - Tags them `Quarantined=True`  
   - Rotates compromised secrets via **Secrets Manager**
4. **SNS** sends a real-time security alert.

---

## 🧾 Lambda Code

See [lambda/security_automation.py](lambda/security_automation.py).

Environment variables:
```bash
SNS_TOPIC_ARN=<your_sns_topic_arn>
QUARANTINE_SG=<your_quarantine_sg_id>
ALLOWED_SECRET_USERS=user1,user2
```

---

## 📜 IAM Permissions

Lambda function must have permissions for:
- `ec2:DescribeInstances`
- `ec2:ModifyInstanceAttribute`
- `ec2:CreateTags`
- `secretsmanager:RotateSecret`
- `sns:Publish`
- `logs:*`

See [iam/lambda_policy.json](iam/lambda_policy.json).

---

## 🧱 EventBridge Rule

Detects EC2 or Secret Manager events:  
See [eventbridge/event_rule.json](eventbridge/event_rule.json)

---

## 🚀 Deploy with AWS SAM

```bash
sam build
sam deploy --guided
```

Or deploy manually by creating a Lambda and adding environment variables.

---

## 📢 Example Alert Message

```
🚨 Public SSH access detected and quarantined for SG: sg-0abc123 by arn:aws:iam::123:user/Alice
```
or
```
🚨 Unauthorized secret access detected! Secret: my-app/db-pass, User: arn:aws:iam::456:role/TempRole
```

---

## 🧠 Future Enhancements
- Integrate AWS Config for compliance tracking  
- Extend to S3 data exfiltration detection  
- Add Slack/Teams integration for alerts  

---

## 🏷️ Tags
#AWS #CloudSecurity #DevSecOps #Serverless #Automation #EC2 #Lambda #SecretsManager #EventBridge #CyberSecurity #AWSCommunity
