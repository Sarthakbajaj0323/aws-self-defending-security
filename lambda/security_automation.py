import json, boto3, os

ec2 = boto3.client('ec2')
sns = boto3.client('sns')
secretsmanager = boto3.client('secretsmanager')

SNS_TOPIC_ARN = os.environ['SNS_TOPIC_ARN']
QUARANTINE_SG = os.environ['QUARANTINE_SG']
ALLOWED_USERS = [u.strip() for u in os.environ.get('ALLOWED_SECRET_USERS', '').split(',')]

def handler(event, context):
    detail = event.get('detail', {})
    event_name = detail.get('eventName')
    user = detail.get('userIdentity', {}).get('arn', 'unknown')

    print(f"Event: {event_name} by {user}")

    if event_name == "AuthorizeSecurityGroupIngress":
        sg_id = detail['requestParameters']['groupId']
        ip_permissions = detail['requestParameters'].get('ipPermissions', [])
        for perm in ip_permissions:
            for ip_range in perm.get('ipRanges', []):
                cidr = ip_range.get('cidrIp')
                port = perm.get('fromPort')
                if cidr == '0.0.0.0/0' and port == 22:
                    isolate_instances(sg_id, user)
                    send_alert(f"🚨 Public SSH access detected and quarantined for SG: {sg_id} by {user}")

    if event_name == "GetSecretValue" and user not in ALLOWED_USERS:
        secret_name = detail['requestParameters']['secretId']
        rotate_secret(secret_name, user)
        send_alert(f"🚨 Unauthorized secret access detected! Secret: {secret_name}, User: {user}")

def isolate_instances(sg_id, user):
    print(f"Isolating instances in SG {sg_id}")
    reservations = ec2.describe_instances(Filters=[{'Name': 'instance.group-id', 'Values': [sg_id]}])
    instances = [i['InstanceId'] for r in reservations['Reservations'] for i in r['Instances']]

    for instance_id in instances:
        ec2.modify_instance_attribute(InstanceId=instance_id, Groups=[QUARANTINE_SG])
        ec2.create_tags(Resources=[instance_id], Tags=[{'Key': 'Quarantined', 'Value': 'True'}])
        print(f"Instance {instance_id} isolated")

def rotate_secret(secret_name, user):
    try:
        secretsmanager.rotate_secret(SecretId=secret_name)
        print(f"Rotated secret {secret_name}")
    except Exception as e:
        print(f"Error rotating secret: {e}")

def send_alert(message):
    sns.publish(TopicArn=SNS_TOPIC_ARN, Message=message, Subject="AWS Security Alert")
    print(f"Alert sent: {message}")
