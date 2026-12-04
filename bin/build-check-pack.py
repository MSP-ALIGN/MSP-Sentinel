#!/usr/bin/env python3
# Step 1 of building the check-template pack (1.76), for maintainers: read a checkout of the public Nuclei template
# library (https://github.com/projectdiscovery/nuclei-templates, MIT license) and print its HTTP and TCP templates as
# JSON, in their source form. Step 2 (bin/check-pack.php) compiles each one with Sentinel's engine and keeps only those
# that pass every safety rule, so this step only converts YAML to JSON and drops the obviously excluded kinds early.
#
# Usage: python3 -I bin/build-check-pack.py /path/to/nuclei-templates > /tmp/templates.json
# Needs PyYAML. Run it with -I: the template checkout is downloaded data, never imported or executed.
import json
import os
import sys

import yaml

SKIP_DIRS = {'.git', '.github', 'helpers', 'profiles', 'workflows', 'code', 'headless', 'javascript', 'file', 'dns', 'ssl', 'cloud', 'dast', 'passive'}
KEEP = ('http', 'requests', 'tcp', 'network')


def main(root: str) -> None:
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for name in sorted(filenames):
            if not name.endswith('.yaml'):
                continue
            path = os.path.join(dirpath, name)
            try:
                with open(path, encoding='utf-8') as fh:
                    t = yaml.safe_load(fh)
            except Exception:
                continue
            if not isinstance(t, dict) or 'id' not in t or not any(k in t for k in KEEP):
                continue
            info = t.get('info') or {}
            keep_info = {k: info.get(k) for k in ('name', 'severity', 'tags', 'description', 'remediation', 'reference', 'classification') if k in info}
            if isinstance(keep_info.get('classification'), dict):
                keep_info['classification'] = {'cve-id': keep_info['classification'].get('cve-id')}
            t['info'] = keep_info
            t.pop('metadata', None)
            out.append(t)
    json.dump({'templates': out}, sys.stdout, default=str, separators=(',', ':'))


if __name__ == '__main__':
    if len(sys.argv) != 2 or not os.path.isdir(sys.argv[1]):
        sys.exit('Usage: build-check-pack.py /path/to/nuclei-templates')
    main(sys.argv[1])
