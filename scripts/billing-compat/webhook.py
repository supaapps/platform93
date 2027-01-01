import json
import os
from importlib.metadata import version

from platform93_auth.machine import MachineClient
from platform93_webhooks import assert_supported_platform_event, verify_webhook

f = json.loads(os.environ["FIXTURE"])
if version("supaapps-platform93-auth") != os.environ["RELEASE"]:
    raise ValueError("unexpected machine client version")
client = MachineClient(base_url=f["URL"], application_id=f["App"], client_id=f["Client"],
                       client_secret="fixture-secret", scopes=os.environ["SCOPES"].split())
summary = client.get_billing("user", f["User"])
sub, = summary["subscriptions"]
if summary["billing_profile"]["subject_id"] != f["User"] or sub["status"] != "trialing":
    raise ValueError("unexpected billing summary")
if len(client.get_entitlements("user", f["User"])["items"]) != 2:
    raise ValueError("unexpected grant count")

body = f["Event"].encode()
header = os.environ["SIGNATURE"]
event = verify_webhook(body, header, "fixture")
assert_supported_platform_event(event)
if event["type"] != "entitlement.granted" or version("supaapps-platform93-webhooks") != os.environ["RELEASE"]:
    raise ValueError("unexpected webhook or version")
try:
    verify_webhook(body + b" ", header, "fixture")
except ValueError:
    print("PASS", os.environ["LABEL"], "Python machine billing, grants and signed event")
else:
    raise ValueError("tampered event")
