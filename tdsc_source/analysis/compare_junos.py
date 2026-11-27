import pandas as pd, re
z = pd.read_csv('jv.tsv', sep='\t')
b = pd.read_csv('../b3/bf_oracle_verdicts.tsv', sep='\t'); b = b[b.format != 'CISCO_IOS']
def node_of(c):
    if c.endswith('.conf'): return re.match(r'([a-z]{4})', c).group(1) + '-re0'
    if 'testconfigs__' in c: return c.split('testconfigs__')[1]
    if 'sample_01.junos' in c: return 'test01_ex'   # ASSUMPTION: hostname of sample_01.junos
z['node'] = z.config_id.map(node_of)
print('unmapped', set(z.node) - set(b.node), set(b.node) - set(z.node))
m = z.merge(b.rename(columns={'control': 'control_id'}), on=['node', 'control_id'], how='left')
assert m.batfish_verdict.notna().all()
print(pd.crosstab(m.verdict, m.batfish_verdict, margins=True).to_string())
d = m[(m.verdict != m.batfish_verdict) & (m.batfish_verdict != 'NEEDS_REVIEW') & (m.verdict != 'NEEDS_REVIEW')]
print(d.groupby(['control_id', 'verdict', 'batfish_verdict']).size().to_string())
print(d[['config_id', 'control_id', 'verdict', 'batfish_verdict', 'evidence_lines']].to_string())
m.to_csv('junos_zk_vs_batfish.tsv', sep='\t', index=False)
