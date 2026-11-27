import re

terms = ['500 router', '64-node', '2.5 hour', 'millisecond recursive', 'sonic', 'dent', 'vyos', 'tier l1 deployable', 'enterprise scale', 'thousand device', 'arbitrary fleet', 'under 5 minute']

files = ['d:/sih/tdsc_source/main.tex', 'd:/sih/tdsc_source/sec_security_eval.tex', 'd:/sih/tdsc_source/sec_discussion_app.tex']

for f in files:
    with open(f, 'r', encoding='utf-8') as fp:
        content = fp.read()
    for t in terms:
        for m in re.finditer(re.escape(t), content, re.IGNORECASE):
            start = max(0, m.start() - 50)
            end = min(len(content), m.end() + 50)
            print(f'{f}: match for "{t}":')
            print('  ...', content[start:end].replace('\n', ' '), '...')
