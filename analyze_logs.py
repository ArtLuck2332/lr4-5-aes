import json,sys,collections
from pathlib import Path
p=Path(sys.argv[1] if len(sys.argv)>1 else 'reports/demo-events.jsonl'); c=collections.Counter(); errors=collections.Counter(); invalid=0
for line in p.read_text().splitlines():
    try:
        e=json.loads(line); c[(e['operation'],e['result'])]+=1
        if e['result']=='error': errors[e.get('error_type','unknown')]+=1
    except (ValueError,KeyError,TypeError): invalid+=1
print(json.dumps({'events':sum(c.values()),'counts':{'/'.join(k):v for k,v in c.items()},'error_types':dict(errors),'invalid_records':invalid,'review_required':sum(errors.values())>=3},indent=2))
