import glob, os, subprocess

src_dir = 'd:/sih/tdsc_source/figs'
clean_dir = 'd:/sih/tdsc_source/figs_clean'
os.makedirs(clean_dir, exist_ok=True)

for f in sorted(glob.glob(src_dir + '/*.pdf')):
    base = os.path.basename(f)
    wsl_src = f'/mnt/d/sih/tdsc_source/figs/{base}'
    wsl_dst = f'/mnt/d/sih/tdsc_source/figs_clean/{base}'
    subprocess.run(['wsl', 'pdftocairo', '-pdf', wsl_src, wsl_dst], check=True)
    res_orig = subprocess.run(['wsl', 'pdftotext', wsl_src, '-'], capture_output=True)
    res_clean = subprocess.run(['wsl', 'pdftotext', wsl_dst, '-'], capture_output=True)
    print(f'{base}: {len(res_orig.stdout)} bytes -> {len(res_clean.stdout)} bytes')
