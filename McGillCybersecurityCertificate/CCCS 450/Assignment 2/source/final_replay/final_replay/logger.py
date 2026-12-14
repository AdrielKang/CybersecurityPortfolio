import json
from datetime import datetime, timezone

REQUIRED = ("groupID", "sessionID", "messageType", "result", "failureCategory")


def security_log(group_id, session_id, message_type, result, failure_category="NONE", **extra):
    record = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "groupID": group_id,
        "sessionID": session_id,
        "messageType": message_type,
        "result": result,
        "failureCategory": failure_category,
        **extra,
    }
    # Never pass secret values through extra.
    print(json.dumps(record, sort_keys=True))
    return record
