import json
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(PROJECT_ROOT))

from auditor.pipeline import parse_config, select_parser, evaluate
from evaluation.compliance_benchmark.runner import apply_remediation_to_text

with open('evaluation/compliance_benchmark/ground_truth.json', 'r', encoding='utf-8') as f:
    gt = json.load(f)

cases = [c for c in gt['cases'] if c.get('remediation_testable')]
print(f'Total remediation testable cases: {len(cases)}')

for idx, c in enumerate(cases, 1):
    case_id = c['case_id']
    rule = c['target_rule']
    vendor = c['vendor']
    platform = c['platform']
    lp = Path(c['local_path'])
    config_text = lp.read_text(encoding='utf-8', errors='replace')
    
    parser_cls, _ = select_parser(config_text)
    parser = parser_cls()
    baseline = parse_config(parser, config_text, source_file=c['filename'])
    outcome = evaluate(baseline, ['CIS'])
    
    target_res = next((cr for cr in outcome.results if (cr.internal_control_id or cr.rule_id) == rule), None)
    if not target_res:
        print(f'{idx}. {case_id}: NO TARGET RESULT FOUND')
        continue
    
    remed_cmds = target_res.remediation.commands if target_res.remediation else []
    remediated_text = apply_remediation_to_text(config_text, platform, remed_cmds)
    
    re_status = 'UNKNOWN'
    re_res = None
    try:
        re_parser_cls, _ = select_parser(remediated_text)
        re_parser = re_parser_cls()
        re_baseline = parse_config(re_parser, remediated_text, source_file='remediated')
        re_outcome = evaluate(re_baseline, ['CIS'])
        re_res = next((cr for cr in re_outcome.results if (cr.internal_control_id or cr.rule_id) == rule), None)
        re_status = re_res.status.value if re_res else 'UNKNOWN'
    except Exception as e:
        re_status = f'ERROR: {e}'
        
    print(f'=== Case {idx}: {case_id} ===')
    print(f'  Rule: {rule} | Vendor: {vendor} | Platform: {platform}')
    print(f'  Orig Status: {target_res.status.value}')
    print(f'  Remediation Commands: {remed_cmds}')
    print(f'  Re-audit Status: {re_status}')
    if re_status != 'PASS':
        msg = re_res.message if re_res else 'N/A'
        print(f'  Message after: {msg}')
