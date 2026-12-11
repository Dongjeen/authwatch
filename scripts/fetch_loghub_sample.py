"""Download the public Loghub OpenSSH sample (2,000 lines from a real lab server) into data/.

Loghub: https://github.com/logpai/loghub, free for research and academic use, with a link back.
The file is not committed to this repository; run this script to get it, then:

    authwatch data/OpenSSH_2k.log --year 2015 -o report.md --chart hourly.png
"""

import pathlib
import urllib.request

URL = "https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log"
target = pathlib.Path(__file__).resolve().parents[1] / "data" / "OpenSSH_2k.log"
target.parent.mkdir(exist_ok=True)
urllib.request.urlretrieve(URL, target)
print(f"saved {target} ({sum(1 for _ in target.open(encoding='utf-8', errors='replace'))} lines)")
