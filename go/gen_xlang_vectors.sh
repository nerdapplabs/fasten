#!/bin/sh
# Regenerate go/xlang_vectors.json by sealing through the Python SDK's
# sealer, which calls fasten-core. The vectors MUST be produced by the SDK,
# never hand-written: a hand-pinned constant compares Go against Go and
# cannot detect the two SDKs diverging. Each vector keeps a fixed detail
# salt, so two runs give the same file. The output goes to a temp file
# first, so a failed run leaves the committed vectors as they are.
set -eu
cd "$(dirname "$0")/.."
tmp=$(mktemp go/xlang_vectors.json.XXXXXX)
trap 'rm -f "$tmp"' EXIT
docker run --rm -v "$PWD":/w -w /w/python \
  -e FASTEN_CORE_LIB=/w/fasten-core/target/release/libfasten_core.so \
  python:3.12-slim sh -c "pip install -q -e '.[sqlite]' && python3 - <<'PY'
import json
from datetime import datetime, timezone
from fasten.attrs import AuditRow
from fasten.chain import _seal as seal
out=[]
for label, ts, salt in [
    ('micros',       datetime(2026,6,15,10,30,45,123456, tzinfo=timezone.utc),
     '8a475fc37d9afa77d4d958ba88e1ee7230e66ed5d00383253b06a34a4c414cb5'),
    ('whole_second', datetime(2026,6,15,10,30,45,0,      tzinfo=timezone.utc),
     'ebcf1d74b84a30b5d5cd1215049062a8a1022281a1b21ad4509f2625ccafbf46'),
    ('one_micro',    datetime(2026,6,15,10,30,45,1,      tzinfo=timezone.utc),
     '84e6db47bc0ade4f93c9408184e37471356b4c2f411f7466f722dcc8bdac101c'),
]:
    r = AuditRow(id='evt-abc123', origin_id='evt-abc123', monotonic_seq=1, timestamp=ts,
        code='ORDER_PLACED', action='create', severity='info', service_id='gateway',
        source_node_id='node-1', tenant_id='tenant-x', actor='alice', actor_kind='user',
        target='order/42', category='order', domain='sales', method='http',
        request_id='req-xyz', detail={'qty':3,'sku':'WIDGET'}, detail_salt=salt)
    out.append({'label':label,'row':seal('genesis', r).to_dict()})
print(json.dumps(out, indent=1))
PY" > "$tmp"
mv "$tmp" go/xlang_vectors.json
echo "regenerated go/xlang_vectors.json"
