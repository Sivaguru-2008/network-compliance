import pandas as pd, re, math
b = pd.read_csv('bf_oracle_verdicts.tsv', sep='\t'); b = b[b.format == 'CISCO_IOS']
t = pd.read_csv('results/batfish_oracle.tsv', sep='\t')
def node_of(cfg):
    if cfg.startswith('batfish_batfish__networks'): return re.search(r'configs__(.+)\.cfg', cfg).group(1)
    if cfg.endswith('ios-line'): return 'ios-line'
    if cfg.endswith('_rtr.cfg'): return 'ios__' + cfg[:-4]
    m = re.search(r'sample_(\d+)\.ios', cfg)
    if m: return 's11-cedge01' if m.group(1) == '10' else 'foo__configs__ios__' + cfg   # ASSUMPTION: sample_10 hostname s11-cedge01
t['node'] = t.config.map(node_of)
m = t.merge(b, on=['node', 'control'], how='left')
assert m.batfish_verdict.notna().all(), m[m.batfish_verdict.isna()]
m[['config', 'node', 'control', 'zknetaudit_verdict', 'batfish_verdict']].to_csv('ios_zk_vs_batfish.tsv', sep='\t', index=False)
print(pd.crosstab(m.zknetaudit_verdict, m.batfish_verdict, margins=True).to_string())
dec = m[m.batfish_verdict != 'NEEDS_REVIEW']; both = dec[dec.zknetaudit_verdict != 'NEEDS_REVIEW']
agree = (both.zknetaudit_verdict == both.batfish_verdict).sum()
fp = m[(m.zknetaudit_verdict == 'PASS') & (m.batfish_verdict == 'FAIL')]
print('batfish decided', len(dec), '| both decided', len(both), '| agree', agree, f'{agree/len(both):.4f}')
print('zk NR where batfish decided:', (dec.zknetaudit_verdict == 'NEEDS_REVIEW').sum())
print('FALSE PASSES (zk PASS, bf FAIL):', len(fp)); print(fp[['config','control']].to_string())
print('zk FAIL / bf PASS:'); print(m[(m.zknetaudit_verdict=='FAIL')&(m.batfish_verdict=='PASS')][['config','control']].to_string())
print('zk decided / bf decided disagreement other:'); print(both[both.zknetaudit_verdict!=both.batfish_verdict][['config','control','zknetaudit_verdict','batfish_verdict']].to_string())
nf = (dec.batfish_verdict == 'FAIL').sum()
print('bf FAIL n=', nf, 'CP upper (one-sided 95%)=', 1 - 0.05 ** (1 / nf), 'two-sided 97.5%=', 1 - 0.025 ** (1 / nf))
print(pd.crosstab(m.control, [m.zknetaudit_verdict, m.batfish_verdict]).to_string())
