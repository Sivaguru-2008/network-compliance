import sys
from pathlib import Path
sys.path.append('/mnt/d/sih/research/zk-compliance/nos/vm')
import ima_tools

ref_entries = ima_tools.parse(open('/home/sivaguru_rm/nos/vm/reference/ima.bin', 'rb').read())
e2e_entries = ima_tools.parse(open('/home/sivaguru_rm/zk-dev/e2e/ev/ima.bin', 'rb').read())
atk_entries = ima_tools.parse(open('/home/sivaguru_rm/zk-dev/attacks/honest/ima.bin', 'rb').read())

print(f"ref: {len(ref_entries)}, e2e: {len(e2e_entries)}, atk: {len(atk_entries)}")

ref_names = set(e.get('name', '') for e in ref_entries)
ref_digests = set(e['digest'] for e in ref_entries)

print("In atk but not in ref (by name):")
for e in atk_entries:
    if e.get('name', '') not in ref_names:
        print(" ", e.get('name'), e['digest'].hex()[:16])

print("\nIn e2e but not in ref (by name):")
for e in e2e_entries:
    if e.get('name', '') not in ref_names:
        print(" ", e.get('name'), e['digest'].hex()[:16])
