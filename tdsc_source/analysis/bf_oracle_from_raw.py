"""Derive Batfish oracle verdicts directly from raw Batfish exports (bf_vimodel_all.json, bf_nodeprops_all.json).
Rules are fixed in advance (from results/batfish_control_map.md, with deviations documented in RULES below).
REVIEW = Batfish does not model the fact, or the fact is ambiguous in Batfish's model."""
import json, sys, pandas as pd
V = json.load(open('bf_vimodel_all.json'))['answerElements'][0]['nodes']
NP = {r['Node']: r for r in json.load(open('bf_nodeprops_all.json'))}

def vty(c): return [l for l in c['lines'].values() if l['lineType'] == 'VTY']

def ios(node):
    c = V[node]['vendorFamily']['cisco']; np_ = NP[node]; L = vty(c); out = {}
    out['CIS-IOS-1.1.1'] = 'PASS' if c['aaa'] and c['aaa'].get('newModel') else 'FAIL'
    if not L: out['CIS-IOS-1.2.2'] = 'NEEDS_REVIEW'
    else:
        ti = [set(x.lower() for x in l['transportInput']) for l in L]
        if any(t & {'telnet', 'all'} for t in ti): out['CIS-IOS-1.2.2'] = 'FAIL'
        elif all(t == {'ssh'} for t in ti): out['CIS-IOS-1.2.2'] = 'PASS'
        else: out['CIS-IOS-1.2.2'] = 'NEEDS_REVIEW'   # unspecified transport -> release default
    secs = [60 * (l['execTimeoutMinutes'] or 0) + (l['execTimeoutSeconds'] or 0) for l in L]
    if not L or all(s == 0 for s in secs): out['CIS-IOS-1.2.9'] = 'NEEDS_REVIEW'  # Batfish: unset == 0
    elif any(s > 600 for s in secs): out['CIS-IOS-1.2.9'] = 'FAIL'
    elif all(0 < s <= 600 for s in secs): out['CIS-IOS-1.2.9'] = 'PASS'
    else: out['CIS-IOS-1.2.9'] = 'NEEDS_REVIEW'
    pe = (c['services'] or {}).get('password-encryption', {}).get('enabled', False)
    out['CIS-IOS-1.4.1-1.4.2'] = 'PASS' if c['enableSecret'] and pe else 'FAIL'
    out['CIS-IOS-1.5.2-1.5.3'] = 'NEEDS_REVIEW'   # map: not decidable
    out['CIS-IOS-2.1-HTTP-SERVER'] = 'NEEDS_REVIEW'
    ver = (c['ssh'] or {}).get('version')
    out['CIS-IOS-2.1.1.6'] = 'PASS' if ver == 2 else ('FAIL' if ver == 1 else 'NEEDS_REVIEW')
    lg = c['logging'] or {}
    on = lg.get('on', True) is not False
    out['CIS-IOS-2.2.2-2.2.4'] = 'PASS' if on and (np_['Logging_Servers'] or lg.get('buffered')) else 'FAIL'
    if not L: out['CIS-IOS-1.2-VTY-ACCESS-CLASS'] = 'NEEDS_REVIEW'
    else: out['CIS-IOS-1.2-VTY-ACCESS-CLASS'] = 'PASS' if all(l['inputAccessList'] for l in L) else 'FAIL'  # CIS: every VTY line
    b = c['banners'] or {}
    out['CIS-IOS-1.6-LOGIN-BANNER'] = 'PASS' if any((b.get(k) or '').strip() for k in ('login', 'motd')) else 'FAIL'
    out['CIS-IOS-1.1-PASSWORD-MIN-LENGTH'] = 'NEEDS_REVIEW'
    out['CIS-IOS-2.3-NTP-CONFIGURED'] = 'PASS' if np_['NTP_Servers'] else 'FAIL'
    out['CIS-IOS-1.5-SNMP-NO-WRITE'] = 'NEEDS_REVIEW'
    # secondary (not in pre-specified map): SNMP from VI snmpServer
    comms = {}
    for vr in V[node]['vrfs'].values():
        s = vr.get('snmpServer') or {}
        comms.update(s.get('communities') or {})
    sec = {'SNMP-DEFAULT(VI)': 'FAIL' if {k.lower() for k in comms} & {'public', 'private'} else 'PASS',
           'SNMP-NO-WRITE(VI)': 'FAIL' if any(x.get('rw') for x in comms.values()) else 'PASS'}
    return out, sec

def junos(node):
    j = V[node]['vendorFamily']['juniper']; np_ = NP[node]; out = {}
    order = [m.upper() for m in ((j.get('systemAuthenticationOrder') or {}).get('methods') or [])]
    out['CIS-JUNOS-AAA-CENTRALISED'] = 'PASS' if any('RADIUS' in m or 'TACACS' in m for m in order) or np_['TACACS_Servers'] or j.get('tacplusServers') else 'FAIL'
    out['CIS-JUNOS-IDLE-TIMEOUT'] = 'NEEDS_REVIEW'
    out['CIS-JUNOS-LOGIN-BANNER'] = 'NEEDS_REVIEW'
    lo = [i for n_, i in V[node]['interfaces'].items() if n_.startswith('lo0')]
    out['CIS-JUNOS-MGMT-FILTER'] = 'PASS' if any(i.get('incomingFilter') or i.get('incomingFilterName') for i in lo) else 'FAIL'
    out['CIS-JUNOS-NO-CLEARTEXT-SERVICES'] = 'FAIL' if 'telnet' in (j.get('lines') or {}) else 'NEEDS_REVIEW'  # FTP unmodeled
    out['CIS-JUNOS-NO-JWEB-HTTP'] = 'NEEDS_REVIEW'
    out['CIS-JUNOS-NTP-CONFIGURED'] = 'PASS' if np_['NTP_Servers'] else 'FAIL'
    out['CIS-JUNOS-PASSWORD-MIN-LENGTH'] = 'NEEDS_REVIEW'
    out['CIS-JUNOS-ROOT-AUTH-HASHED'] = 'PASS' if j.get('rootAuthenticationEncryptedPassword') else 'FAIL'
    comms = {}
    for vr in V[node]['vrfs'].values(): comms.update(((vr.get('snmpServer') or {}).get('communities')) or {})
    out['CIS-JUNOS-SNMP-NO-DEFAULT-COMMUNITY'] = 'FAIL' if {k.lower() for k in comms} & {'public', 'private'} else 'PASS'
    out['CIS-JUNOS-SNMP-NO-WRITE'] = 'NEEDS_REVIEW'
    out['CIS-JUNOS-SSH-V2'] = 'NEEDS_REVIEW'
    out['CIS-JUNOS-SYSLOG-DESTINATION'] = 'PASS' if np_['Logging_Servers'] else 'FAIL'
    sec = {'SNMP-NO-WRITE(VI)': 'FAIL' if any(x.get('rw') for x in comms.values()) else 'PASS'}
    return out, sec

rows = []; sec_rows = []
for node, n in V.items():
    f = ios if n['configurationFormat'] == 'CISCO_IOS' else junos
    o, s = f(node)
    rows += [(node, n['configurationFormat'], k, v) for k, v in o.items()]
    sec_rows += [(node, k, v) for k, v in s.items()]
pd.DataFrame(rows, columns=['node', 'format', 'control', 'batfish_verdict']).to_csv('bf_oracle_verdicts.tsv', sep='\t', index=False)
pd.DataFrame(sec_rows, columns=['node', 'check', 'batfish_verdict']).to_csv('bf_oracle_secondary.tsv', sep='\t', index=False)
print(len(rows), 'verdicts')
