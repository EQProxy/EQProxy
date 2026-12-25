# Scout on pushed failed candidate (arm64)
    i New version 1.30.0 available (installed version is 1.28.0) at https://github.com/docker/scout-cli
    ✓ SBOM obtained from attestation, 70 packages found
    ✓ Provenance obtained from attestation
    ✗ Detected 11 vulnerable packages with a total of 4 vulnerabilities
<h2>:mag: Vulnerabilities of <code>ghcr.io/eqproxy/eqproxy:0.10.5-candidate</code></h2>

<details open="true"><summary>:package: Image Reference</strong> <code>ghcr.io/eqproxy/eqproxy:0.10.5-candidate</code></summary>
<table>
<tr><td>digest</td><td><code>sha256:0fdf0033b3a185f4da62e4401e60d41142481ce590fc14ca534b4c65e3d719e7</code></td><tr><tr><td>vulnerabilities</td><td><img alt="critical: 0" src="https://img.shields.io/badge/critical-0-lightgrey"/> <img alt="high: 33" src="https://img.shields.io/badge/high-33-e25d68"/> <img alt="medium: 0" src="https://img.shields.io/badge/medium-0-lightgrey"/> <img alt="low: 11" src="https://img.shields.io/badge/low-11-fce1a9"/> <!-- unspecified: 0 --></td></tr>
<tr><td>platform</td><td>linux/arm64</td></tr>
<tr><td>size</td><td>21 MB</td></tr>
<tr><td>packages</td><td>70</td></tr>
</table>
</details></table>
</details>

<table>
<tr><td valign="top">
<details><summary><img alt="critical: 0" src="https://img.shields.io/badge/C-0-lightgrey"/> <img alt="high: 3" src="https://img.shields.io/badge/H-3-e25d68"/> <img alt="medium: 0" src="https://img.shields.io/badge/M-0-lightgrey"/> <img alt="low: 1" src="https://img.shields.io/badge/L-1-fce1a9"/> <!-- unspecified: 0 --><strong>ld-linux-2.44</strong> <code>2.44-r31</code> (apk)</summary>

<small><code>pkg:apk/wolfi/ld-linux-2.44@2.44-r31?arch=aarch64&distro=wolfi</code></small><br/>

```dockerfile
# Dockerfile (98:98)
FROM cgr.dev/chainguard/wolfi-base:latest@sha256:2e22ccbdda930c47e6b315a6a41a7480c595fc0a0ddfadda0fad58b1edb86e54 AS runtime
```

<br/>

<a href="https://scout.docker.com/v/CVE-2026-136270?s=chainguard&n=ld-linux-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--136270" src="https://img.shields.io/badge/CVE--2026--136270-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.238%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>15th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146838?s=chainguard&n=ld-linux-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--146838" src="https://img.shields.io/badge/CVE--2026--146838-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.205%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>11th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146837?s=chainguard&n=ld-linux-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r38"><img alt="high : CVE--2026--146837" src="https://img.shields.io/badge/CVE--2026--146837-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r38</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r38</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.357%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>31st percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-145112?s=chainguard&n=ld-linux-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r37"><img alt="low : CVE--2026--145112" src="https://img.shields.io/badge/CVE--2026--145112-lightgrey?label=low%20&labelColor=fce1a9"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r37</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r37</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.388%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>35th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>
</details></td></tr>

<tr><td valign="top">
<details><summary><img alt="critical: 0" src="https://img.shields.io/badge/C-0-lightgrey"/> <img alt="high: 3" src="https://img.shields.io/badge/H-3-e25d68"/> <img alt="medium: 0" src="https://img.shields.io/badge/M-0-lightgrey"/> <img alt="low: 1" src="https://img.shields.io/badge/L-1-fce1a9"/> <!-- unspecified: 0 --><strong>libcrypt1-2.44</strong> <code>2.44-r31</code> (apk)</summary>

<small><code>pkg:apk/wolfi/libcrypt1-2.44@2.44-r31?arch=aarch64&origin=glibc-2.44</code></small><br/>

```dockerfile
# Dockerfile (98:98)
FROM cgr.dev/chainguard/wolfi-base:latest@sha256:2e22ccbdda930c47e6b315a6a41a7480c595fc0a0ddfadda0fad58b1edb86e54 AS runtime
```

<br/>

<a href="https://scout.docker.com/v/CVE-2026-136270?s=chainguard&n=libcrypt1-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--136270" src="https://img.shields.io/badge/CVE--2026--136270-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.238%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>15th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146838?s=chainguard&n=libcrypt1-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--146838" src="https://img.shields.io/badge/CVE--2026--146838-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.205%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>11th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146837?s=chainguard&n=libcrypt1-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r38"><img alt="high : CVE--2026--146837" src="https://img.shields.io/badge/CVE--2026--146837-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r38</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r38</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.357%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>31st percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-145112?s=chainguard&n=libcrypt1-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r37"><img alt="low : CVE--2026--145112" src="https://img.shields.io/badge/CVE--2026--145112-lightgrey?label=low%20&labelColor=fce1a9"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r37</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r37</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.388%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>35th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>
</details></td></tr>

<tr><td valign="top">
<details><summary><img alt="critical: 0" src="https://img.shields.io/badge/C-0-lightgrey"/> <img alt="high: 3" src="https://img.shields.io/badge/H-3-e25d68"/> <img alt="medium: 0" src="https://img.shields.io/badge/M-0-lightgrey"/> <img alt="low: 1" src="https://img.shields.io/badge/L-1-fce1a9"/> <!-- unspecified: 0 --><strong>glibc-2.44</strong> <code>2.44-r31</code> (apk)</summary>

<small><code>pkg:apk/wolfi/glibc-2.44@2.44-r31?arch=aarch64&distro=wolfi</code></small><br/>

```dockerfile
# Dockerfile (98:98)
FROM cgr.dev/chainguard/wolfi-base:latest@sha256:2e22ccbdda930c47e6b315a6a41a7480c595fc0a0ddfadda0fad58b1edb86e54 AS runtime
```

<br/>

<a href="https://scout.docker.com/v/CVE-2026-136270?s=chainguard&n=glibc-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--136270" src="https://img.shields.io/badge/CVE--2026--136270-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.238%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>15th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146838?s=chainguard&n=glibc-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--146838" src="https://img.shields.io/badge/CVE--2026--146838-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.205%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>11th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146837?s=chainguard&n=glibc-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r38"><img alt="high : CVE--2026--146837" src="https://img.shields.io/badge/CVE--2026--146837-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r38</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r38</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.357%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>31st percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-145112?s=chainguard&n=glibc-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r37"><img alt="low : CVE--2026--145112" src="https://img.shields.io/badge/CVE--2026--145112-lightgrey?label=low%20&labelColor=fce1a9"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r37</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r37</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.388%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>35th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>
</details></td></tr>

<tr><td valign="top">
<details><summary><img alt="critical: 0" src="https://img.shields.io/badge/C-0-lightgrey"/> <img alt="high: 3" src="https://img.shields.io/badge/H-3-e25d68"/> <img alt="medium: 0" src="https://img.shields.io/badge/M-0-lightgrey"/> <img alt="low: 1" src="https://img.shields.io/badge/L-1-fce1a9"/> <!-- unspecified: 0 --><strong>glibc-2.44-locale-posix</strong> <code>2.44-r31</code> (apk)</summary>

<small><code>pkg:apk/wolfi/glibc-2.44-locale-posix@2.44-r31?arch=aarch64&origin=glibc-2.44</code></small><br/>

```dockerfile
# Dockerfile (98:98)
FROM cgr.dev/chainguard/wolfi-base:latest@sha256:2e22ccbdda930c47e6b315a6a41a7480c595fc0a0ddfadda0fad58b1edb86e54 AS runtime
```

<br/>

<a href="https://scout.docker.com/v/CVE-2026-136270?s=chainguard&n=glibc-2.44-locale-posix&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--136270" src="https://img.shields.io/badge/CVE--2026--136270-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.238%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>15th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146838?s=chainguard&n=glibc-2.44-locale-posix&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--146838" src="https://img.shields.io/badge/CVE--2026--146838-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.205%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>11th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146837?s=chainguard&n=glibc-2.44-locale-posix&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r38"><img alt="high : CVE--2026--146837" src="https://img.shields.io/badge/CVE--2026--146837-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r38</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r38</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.357%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>31st percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-145112?s=chainguard&n=glibc-2.44-locale-posix&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r37"><img alt="low : CVE--2026--145112" src="https://img.shields.io/badge/CVE--2026--145112-lightgrey?label=low%20&labelColor=fce1a9"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r37</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r37</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.388%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>35th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>
</details></td></tr>

<tr><td valign="top">
<details><summary><img alt="critical: 0" src="https://img.shields.io/badge/C-0-lightgrey"/> <img alt="high: 3" src="https://img.shields.io/badge/H-3-e25d68"/> <img alt="medium: 0" src="https://img.shields.io/badge/M-0-lightgrey"/> <img alt="low: 1" src="https://img.shields.io/badge/L-1-fce1a9"/> <!-- unspecified: 0 --><strong>ld-linux-2.44</strong> <code>2.44-r31</code> (apk)</summary>

<small><code>pkg:apk/wolfi/ld-linux-2.44@2.44-r31?arch=aarch64&origin=glibc-2.44</code></small><br/>

```dockerfile
# Dockerfile (98:98)
FROM cgr.dev/chainguard/wolfi-base:latest@sha256:2e22ccbdda930c47e6b315a6a41a7480c595fc0a0ddfadda0fad58b1edb86e54 AS runtime
```

<br/>

<a href="https://scout.docker.com/v/CVE-2026-136270?s=chainguard&n=ld-linux-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--136270" src="https://img.shields.io/badge/CVE--2026--136270-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.238%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>15th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146838?s=chainguard&n=ld-linux-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--146838" src="https://img.shields.io/badge/CVE--2026--146838-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.205%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>11th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146837?s=chainguard&n=ld-linux-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r38"><img alt="high : CVE--2026--146837" src="https://img.shields.io/badge/CVE--2026--146837-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r38</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r38</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.357%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>31st percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-145112?s=chainguard&n=ld-linux-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r37"><img alt="low : CVE--2026--145112" src="https://img.shields.io/badge/CVE--2026--145112-lightgrey?label=low%20&labelColor=fce1a9"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r37</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r37</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.388%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>35th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>
</details></td></tr>

<tr><td valign="top">
<details><summary><img alt="critical: 0" src="https://img.shields.io/badge/C-0-lightgrey"/> <img alt="high: 3" src="https://img.shields.io/badge/H-3-e25d68"/> <img alt="medium: 0" src="https://img.shields.io/badge/M-0-lightgrey"/> <img alt="low: 1" src="https://img.shields.io/badge/L-1-fce1a9"/> <!-- unspecified: 0 --><strong>glibc-2.44-locale-posix</strong> <code>2.44-r31</code> (apk)</summary>

<small><code>pkg:apk/wolfi/glibc-2.44-locale-posix@2.44-r31?arch=aarch64&distro=wolfi-20230201&upstream=glibc-2.44</code></small><br/>

```dockerfile
# Dockerfile (98:98)
FROM cgr.dev/chainguard/wolfi-base:latest@sha256:2e22ccbdda930c47e6b315a6a41a7480c595fc0a0ddfadda0fad58b1edb86e54 AS runtime
```

<br/>

<a href="https://scout.docker.com/v/CVE-2026-136270?s=chainguard&n=glibc-2.44-locale-posix&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--136270" src="https://img.shields.io/badge/CVE--2026--136270-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.238%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>15th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146838?s=chainguard&n=glibc-2.44-locale-posix&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--146838" src="https://img.shields.io/badge/CVE--2026--146838-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.205%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>11th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146837?s=chainguard&n=glibc-2.44-locale-posix&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r38"><img alt="high : CVE--2026--146837" src="https://img.shields.io/badge/CVE--2026--146837-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r38</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r38</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.357%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>31st percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-145112?s=chainguard&n=glibc-2.44-locale-posix&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r37"><img alt="low : CVE--2026--145112" src="https://img.shields.io/badge/CVE--2026--145112-lightgrey?label=low%20&labelColor=fce1a9"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r37</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r37</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.388%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>35th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>
</details></td></tr>

<tr><td valign="top">
<details><summary><img alt="critical: 0" src="https://img.shields.io/badge/C-0-lightgrey"/> <img alt="high: 3" src="https://img.shields.io/badge/H-3-e25d68"/> <img alt="medium: 0" src="https://img.shields.io/badge/M-0-lightgrey"/> <img alt="low: 1" src="https://img.shields.io/badge/L-1-fce1a9"/> <!-- unspecified: 0 --><strong>glibc-2.44</strong> <code>2.44-r31</code> (apk)</summary>

<small><code>pkg:apk/wolfi/glibc-2.44@2.44-r31?arch=aarch64&origin=glibc-2.44</code></small><br/>

```dockerfile
# Dockerfile (98:98)
FROM cgr.dev/chainguard/wolfi-base:latest@sha256:2e22ccbdda930c47e6b315a6a41a7480c595fc0a0ddfadda0fad58b1edb86e54 AS runtime
```

<br/>

<a href="https://scout.docker.com/v/CVE-2026-136270?s=chainguard&n=glibc-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--136270" src="https://img.shields.io/badge/CVE--2026--136270-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.238%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>15th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146838?s=chainguard&n=glibc-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--146838" src="https://img.shields.io/badge/CVE--2026--146838-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.205%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>11th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146837?s=chainguard&n=glibc-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r38"><img alt="high : CVE--2026--146837" src="https://img.shields.io/badge/CVE--2026--146837-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r38</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r38</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.357%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>31st percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-145112?s=chainguard&n=glibc-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r37"><img alt="low : CVE--2026--145112" src="https://img.shields.io/badge/CVE--2026--145112-lightgrey?label=low%20&labelColor=fce1a9"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r37</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r37</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.388%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>35th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>
</details></td></tr>

<tr><td valign="top">
<details><summary><img alt="critical: 0" src="https://img.shields.io/badge/C-0-lightgrey"/> <img alt="high: 3" src="https://img.shields.io/badge/H-3-e25d68"/> <img alt="medium: 0" src="https://img.shields.io/badge/M-0-lightgrey"/> <img alt="low: 1" src="https://img.shields.io/badge/L-1-fce1a9"/> <!-- unspecified: 0 --><strong>ld-linux-2.44</strong> <code>2.44-r31</code> (apk)</summary>

<small><code>pkg:apk/wolfi/ld-linux-2.44@2.44-r31?arch=aarch64&distro=wolfi-20230201&upstream=glibc-2.44</code></small><br/>

```dockerfile
# Dockerfile (98:98)
FROM cgr.dev/chainguard/wolfi-base:latest@sha256:2e22ccbdda930c47e6b315a6a41a7480c595fc0a0ddfadda0fad58b1edb86e54 AS runtime
```

<br/>

<a href="https://scout.docker.com/v/CVE-2026-136270?s=chainguard&n=ld-linux-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--136270" src="https://img.shields.io/badge/CVE--2026--136270-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.238%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>15th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146838?s=chainguard&n=ld-linux-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--146838" src="https://img.shields.io/badge/CVE--2026--146838-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.205%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>11th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146837?s=chainguard&n=ld-linux-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r38"><img alt="high : CVE--2026--146837" src="https://img.shields.io/badge/CVE--2026--146837-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r38</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r38</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.357%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>31st percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-145112?s=chainguard&n=ld-linux-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r37"><img alt="low : CVE--2026--145112" src="https://img.shields.io/badge/CVE--2026--145112-lightgrey?label=low%20&labelColor=fce1a9"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r37</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r37</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.388%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>35th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>
</details></td></tr>

<tr><td valign="top">
<details><summary><img alt="critical: 0" src="https://img.shields.io/badge/C-0-lightgrey"/> <img alt="high: 3" src="https://img.shields.io/badge/H-3-e25d68"/> <img alt="medium: 0" src="https://img.shields.io/badge/M-0-lightgrey"/> <img alt="low: 1" src="https://img.shields.io/badge/L-1-fce1a9"/> <!-- unspecified: 0 --><strong>glibc-2.44-locale-posix</strong> <code>2.44-r31</code> (apk)</summary>

<small><code>pkg:apk/wolfi/glibc-2.44-locale-posix@2.44-r31?arch=aarch64&distro=wolfi</code></small><br/>

```dockerfile
# Dockerfile (98:98)
FROM cgr.dev/chainguard/wolfi-base:latest@sha256:2e22ccbdda930c47e6b315a6a41a7480c595fc0a0ddfadda0fad58b1edb86e54 AS runtime
```

<br/>

<a href="https://scout.docker.com/v/CVE-2026-136270?s=chainguard&n=glibc-2.44-locale-posix&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--136270" src="https://img.shields.io/badge/CVE--2026--136270-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.238%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>15th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146838?s=chainguard&n=glibc-2.44-locale-posix&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--146838" src="https://img.shields.io/badge/CVE--2026--146838-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.205%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>11th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146837?s=chainguard&n=glibc-2.44-locale-posix&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r38"><img alt="high : CVE--2026--146837" src="https://img.shields.io/badge/CVE--2026--146837-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r38</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r38</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.357%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>31st percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-145112?s=chainguard&n=glibc-2.44-locale-posix&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r37"><img alt="low : CVE--2026--145112" src="https://img.shields.io/badge/CVE--2026--145112-lightgrey?label=low%20&labelColor=fce1a9"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r37</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r37</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.388%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>35th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>
</details></td></tr>

<tr><td valign="top">
<details><summary><img alt="critical: 0" src="https://img.shields.io/badge/C-0-lightgrey"/> <img alt="high: 3" src="https://img.shields.io/badge/H-3-e25d68"/> <img alt="medium: 0" src="https://img.shields.io/badge/M-0-lightgrey"/> <img alt="low: 1" src="https://img.shields.io/badge/L-1-fce1a9"/> <!-- unspecified: 0 --><strong>libcrypt1-2.44</strong> <code>2.44-r31</code> (apk)</summary>

<small><code>pkg:apk/wolfi/libcrypt1-2.44@2.44-r31?arch=aarch64&distro=wolfi</code></small><br/>

```dockerfile
# Dockerfile (98:98)
FROM cgr.dev/chainguard/wolfi-base:latest@sha256:2e22ccbdda930c47e6b315a6a41a7480c595fc0a0ddfadda0fad58b1edb86e54 AS runtime
```

<br/>

<a href="https://scout.docker.com/v/CVE-2026-136270?s=chainguard&n=libcrypt1-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--136270" src="https://img.shields.io/badge/CVE--2026--136270-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.238%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>15th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146838?s=chainguard&n=libcrypt1-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--146838" src="https://img.shields.io/badge/CVE--2026--146838-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.205%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>11th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146837?s=chainguard&n=libcrypt1-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r38"><img alt="high : CVE--2026--146837" src="https://img.shields.io/badge/CVE--2026--146837-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r38</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r38</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.357%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>31st percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-145112?s=chainguard&n=libcrypt1-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r37"><img alt="low : CVE--2026--145112" src="https://img.shields.io/badge/CVE--2026--145112-lightgrey?label=low%20&labelColor=fce1a9"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r37</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r37</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.388%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>35th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>
</details></td></tr>

<tr><td valign="top">
<details><summary><img alt="critical: 0" src="https://img.shields.io/badge/C-0-lightgrey"/> <img alt="high: 3" src="https://img.shields.io/badge/H-3-e25d68"/> <img alt="medium: 0" src="https://img.shields.io/badge/M-0-lightgrey"/> <img alt="low: 1" src="https://img.shields.io/badge/L-1-fce1a9"/> <!-- unspecified: 0 --><strong>libcrypt1-2.44</strong> <code>2.44-r31</code> (apk)</summary>

<small><code>pkg:apk/wolfi/libcrypt1-2.44@2.44-r31?arch=aarch64&distro=wolfi-20230201&upstream=glibc-2.44</code></small><br/>

```dockerfile
# Dockerfile (98:98)
FROM cgr.dev/chainguard/wolfi-base:latest@sha256:2e22ccbdda930c47e6b315a6a41a7480c595fc0a0ddfadda0fad58b1edb86e54 AS runtime
```

<br/>

<a href="https://scout.docker.com/v/CVE-2026-136270?s=chainguard&n=libcrypt1-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--136270" src="https://img.shields.io/badge/CVE--2026--136270-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.238%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>15th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146838?s=chainguard&n=libcrypt1-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r34"><img alt="high : CVE--2026--146838" src="https://img.shields.io/badge/CVE--2026--146838-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r34</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r34</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.205%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>11th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-146837?s=chainguard&n=libcrypt1-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r38"><img alt="high : CVE--2026--146837" src="https://img.shields.io/badge/CVE--2026--146837-lightgrey?label=high%20&labelColor=e25d68"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r38</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r38</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.357%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>31st percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>

<a href="https://scout.docker.com/v/CVE-2026-145112?s=chainguard&n=libcrypt1-2.44&ns=wolfi&t=apk&osn=wolfi&osv=rolling&vr=%3C2.44-r37"><img alt="low : CVE--2026--145112" src="https://img.shields.io/badge/CVE--2026--145112-lightgrey?label=low%20&labelColor=fce1a9"/></a> 

<table>
<tr><td>Affected range</td><td><code><2.44-r37</code></td></tr>
<tr><td>Fixed version</td><td><code>2.44-r37</code></td></tr>
<tr><td>EPSS Score</td><td><code>0.388%</code></td></tr>
<tr><td>EPSS Percentile</td><td><code>35th percentile</code></td></tr>
</table>

<details><summary>Description</summary>
<blockquote>



</blockquote>
</details>
</details></td></tr>
</table>


What's next:
    View base image update recommendations → docker scout recommendations ghcr.io/eqproxy/eqproxy:0.10.5-candidate

