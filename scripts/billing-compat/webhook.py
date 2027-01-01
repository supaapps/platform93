import json
import os
from importlib.metadata import version

from platform93_webhooks import assert_supported_platform_event, verify_webhook

body = json.loads(os.environ["FIXTURE"])["Event"].encode()
header = os.environ["SIGNATURE"]
event = verify_webhook(body, header, "fixture")
assert_supported_platform_event(event)
if event["type"] != "entitlement.granted" or version("supaapps-platform93-webhooks") != os.environ["RELEASE"]:
    raise ValueError("unexpected webhook or version")
try:
    verify_webhook(body + b" ", header, "fixture")
except ValueError:
    print("PASS", os.environ["LABEL"], "Python signed event")
else:
    raise ValueError("tampered event")
