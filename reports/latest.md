# Ten-repository Java dependency security scan

Generated: 2026-12-13 11:50 UTC  
Local model: `lm-studio/deepseek-r1-distill-qwen-7b`  
Vulnerability data: OSV-Scanner / OSV.dev

**Scorecard:** 10/10 repositories scanned · 661 package records · 53 advisory matches · 10 OSV cache hits · 0 summary cache hits
**Cost per run:** $0.00 model API spend (lm-studio runs locally; 4190 prompt and 3949 completion tokens this run; hardware/electricity excluded).
**Summary guard:** 7/10 model summaries passed evidence checks; 3 used deterministic fallback wording.

| Repository | Commit | Manifests | Package records | Findings | Scan status | Cache |
|---|---:|---:|---:|---:|---|---|
| [simplyi/springmvc-ws](https://github.com/simplyi/springmvc-ws) | `6133828787` | 1 | 15 | 1 | Findings | scan |
| [spring-projects/spring-petclinic](https://github.com/spring-projects/spring-petclinic) | `1a87d2987d` | 1 | 22 | 0 | No known matches | scan |
| [spring-petclinic/spring-petclinic-rest](https://github.com/spring-petclinic/spring-petclinic-rest) | `476026ae8b` | 1 | 26 | 0 | No known matches | scan |
| [david-wiggs/test-resolved-vulnerabilities-java](https://github.com/david-wiggs/test-resolved-vulnerabilities-java) (positive control) | `51a33a236c` | 1 | 10 | 38 | Findings | scan |
| [FasterXML/jackson-databind](https://github.com/FasterXML/jackson-databind) | `4aebf76b3d` | 1 | 6 | 0 | No known matches | scan |
| [apache/commons-text](https://github.com/apache/commons-text) | `e11ec46d5c` | 1 | 11 | 0 | No known matches | scan |
| [apache/commons-io](https://github.com/apache/commons-io) | `c70a6d1dd0` | 1 | 8 | 0 | No known matches | scan |
| [apache/logging-log4j2](https://github.com/apache/logging-log4j2) | `d0f71b6b01` | 39 | 542 | 14 | Findings | scan |
| [square/okhttp](https://github.com/square/okhttp) | `86886b5856` | 1 | 4 | 0 | No known matches | scan |
| [google/guava](https://github.com/google/guava) | `c4f943ce26` | 14 | 17 | 0 | No known matches | scan |

> Positive control: `david-wiggs/test-resolved-vulnerabilities-java` intentionally pins vulnerable dependencies in its main Maven build. Its matches demonstrate detection and are excluded from real-project findings.

> A clean result only means OSV-Scanner found no known advisory match in the package data it extracted. It is not a guarantee that the repository is secure.

## simplyi/springmvc-ws

Commit: `61338287871b7d6bc65524631d11906a8fd1aa5d`  
Scan time: 2026-12-13T09:32:21+00:00

OSV-Scanner matched 1 known advisories among 15 extracted package records. These are dependency-version matches and do not establish runtime reachability; review module scope and linked advisories.

| Advisory | Package | Version | CVSS vector | Fixed version | Source |
|---|---|---:|---|---|---|
| [GHSA-c427-hjc3-wrfw (CVE-2019-17495)](https://osv.dev/GHSA-c427-hjc3-wrfw) | `io.springfox:springfox-swagger-ui` | `2.9.2` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H | `2.10.0` | `pom.xml` |

## spring-projects/spring-petclinic

Commit: `1a87d2987d2cb7bd4247859db286b068cad1c40c`  
Scan time: 2026-12-13T09:32:26+00:00

OSV-Scanner found no known advisory matches among 22 extracted package records at scan time. This bounded manifest scan is not a guarantee that the project has no security issues.

## spring-petclinic/spring-petclinic-rest

Commit: `476026ae8bc519b197bc70d55f936b3c6449972d`  
Scan time: 2026-12-13T09:32:29+00:00

OSV-Scanner found no known advisory matches among 26 extracted package records at scan time. This bounded manifest scan is not a guarantee that the project has no security issues.

## david-wiggs/test-resolved-vulnerabilities-java — positive control

Commit: `51a33a236cf1c7d0971abf39e3e23f07b6648e3d`  
Scan time: 2026-12-13T10:43:47+00:00

OSV-Scanner matched 38 known advisories among 10 extracted package records. These are dependency-version matches and do not establish runtime reachability; review module scope and linked advisories.

| Advisory | Package | Version | CVSS vector | Fixed version | Source |
|---|---|---:|---|---|---|
| [GHSA-3wrr-7qpf-2prh (CVE-2026-50193)](https://osv.dev/GHSA-3wrr-7qpf-2prh) | `com.fasterxml.jackson.core:jackson-databind` | `2.12.0` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H | `2.14.0` | `pom.xml` |
| [GHSA-3x8x-79m2-3w2w (CVE-2021-46877)](https://osv.dev/GHSA-3x8x-79m2-3w2w) | `com.fasterxml.jackson.core:jackson-databind` | `2.12.0` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H | `2.12.6, 2.13.1` | `pom.xml` |
| [GHSA-57j2-w4cx-62h2 (CVE-2020-36518)](https://osv.dev/GHSA-57j2-w4cx-62h2) | `com.fasterxml.jackson.core:jackson-databind` | `2.12.0` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H | `2.12.6.1, 2.13.2.1` | `pom.xml` |
| [GHSA-5gvw-p9qm-jgwh (CVE-2026-59889)](https://osv.dev/GHSA-5gvw-p9qm-jgwh) | `com.fasterxml.jackson.core:jackson-databind` | `2.12.0` | CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:H/A:N | `2.18.9, 2.21.5, 2.22.1` | `pom.xml` |
| [GHSA-5jmj-h7xm-6q6v (CVE-2026-54515)](https://osv.dev/GHSA-5jmj-h7xm-6q6v) | `com.fasterxml.jackson.core:jackson-databind` | `2.12.0` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:L/A:N | `2.18.9, 2.21.5, 2.22.1, 3.1.4` | `pom.xml` |
| [GHSA-cxp5-3px4-pw24 (CVE-2026-91777)](https://osv.dev/GHSA-cxp5-3px4-pw24) | `com.fasterxml.jackson.core:jackson-databind` | `2.12.0` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H | `2.18.11, 2.21.7, 2.22.3` | `pom.xml` |
| [GHSA-gx83-3vf8-gh7j (CVE-2026-83557)](https://osv.dev/GHSA-gx83-3vf8-gh7j) | `com.fasterxml.jackson.core:jackson-databind` | `2.12.0` | CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:L/A:L | `2.18.10, 2.21.6, 2.22.2` | `pom.xml` |
| [GHSA-hgj6-7826-r7m5 (CVE-2026-54514)](https://osv.dev/GHSA-hgj6-7826-r7m5) | `com.fasterxml.jackson.core:jackson-databind` | `2.12.0` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N | `2.18.8, 2.21.4` | `pom.xml` |
| [GHSA-j3rv-43j4-c7qm (CVE-2026-54512)](https://osv.dev/GHSA-j3rv-43j4-c7qm) | `com.fasterxml.jackson.core:jackson-databind` | `2.12.0` | CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H | `2.18.8, 2.21.4, 3.1.4` | `pom.xml` |
| [GHSA-jjjh-jjxp-wpff (CVE-2022-42003)](https://osv.dev/GHSA-jjjh-jjxp-wpff) | `com.fasterxml.jackson.core:jackson-databind` | `2.12.0` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H | `2.12.7.1, 2.13.4.2` | `pom.xml` |
| [GHSA-rgv9-q543-rqg4 (CVE-2022-42004)](https://osv.dev/GHSA-rgv9-q543-rqg4) | `com.fasterxml.jackson.core:jackson-databind` | `2.12.0` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H | `2.12.7.1, 2.13.4` | `pom.xml` |
| [GHSA-rmj7-2vxq-3g9f (CVE-2026-54513)](https://osv.dev/GHSA-rmj7-2vxq-3g9f) | `com.fasterxml.jackson.core:jackson-databind` | `2.12.0` | CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H | `2.18.8, 2.21.4, 3.1.4` | `pom.xml` |
| [GHSA-vvgp-rfg2-7rr6 (CVE-2026-77310)](https://osv.dev/GHSA-vvgp-rfg2-7rr6) | `com.fasterxml.jackson.core:jackson-databind` | `2.12.0` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N | `2.18.9, 2.21.5, 2.22.1` | `pom.xml` |
| [GHSA-wjgm-6hv5-3cvf (CVE-2026-19032)](https://osv.dev/GHSA-wjgm-6hv5-3cvf) | `com.fasterxml.jackson.core:jackson-databind` | `2.12.0` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L | `2.18.10, 2.21.6, 2.22.2` | `pom.xml` |
| [GHSA-wv8q-qhhj-9h54 (CVE-2026-91776)](https://osv.dev/GHSA-wv8q-qhhj-9h54) | `com.fasterxml.jackson.core:jackson-databind` | `2.12.0` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H | `2.18.11, 2.21.7, 2.22.3` | `pom.xml` |
| [GHSA-22wj-vf5f-wrvj (CVE-2022-45868)](https://osv.dev/GHSA-22wj-vf5f-wrvj) | `com.h2database:h2` | `1.4.200` | CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H | `2.2.220` | `pom.xml` |
| [GHSA-45hx-wfhj-473x (CVE-2022-23221)](https://osv.dev/GHSA-45hx-wfhj-473x) | `com.h2database:h2` | `1.4.200` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H | `2.1.210` | `pom.xml` |
| [GHSA-7rpj-hg47-cx62 (CVE-2021-23463, SNYK-JAVA-COMH2DATABASE-1769238)](https://osv.dev/GHSA-7rpj-hg47-cx62) | `com.h2database:h2` | `1.4.200` | CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:H | `2.0.202` | `pom.xml` |
| [GHSA-h376-j262-vhq6 (CVE-2021-42392)](https://osv.dev/GHSA-h376-j262-vhq6) | `com.h2database:h2` | `1.4.200` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H | `2.0.206` | `pom.xml` |
| [GHSA-6hgm-866r-3cjv (CVE-2015-6420)](https://osv.dev/GHSA-6hgm-866r-3cjv) | `commons-collections:commons-collections` | `3.2.1` | — | `3.2.2` | `pom.xml` |
| [GHSA-fjq5-5j5f-mvxh (CVE-2015-7501)](https://osv.dev/GHSA-fjq5-5j5f-mvxh) | `commons-collections:commons-collections` | `3.2.1` | CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H | `3.2.2` | `pom.xml` |
| [GHSA-599f-7c49-w659 (CVE-2022-42889)](https://osv.dev/GHSA-599f-7c49-w659) | `org.apache.commons:commons-text` | `1.9` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H | `1.10.0` | `pom.xml` |
| [GHSA-qv9r-c865-cp47 (CVE-2026-49844)](https://osv.dev/GHSA-qv9r-c865-cp47) | `org.apache.logging.log4j:log4j-api` | `2.14.1` | CVSS:4.0/AV:N/AC:L/AT:P/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:L/SA:N | `2.25.5, 2.26.1` | `pom.xml` |
| [GHSA-3pxv-7cmr-fjr4 (CVE-2026-34480)](https://osv.dev/GHSA-3pxv-7cmr-fjr4) | `org.apache.logging.log4j:log4j-core` | `2.14.1` | CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:L/SA:N | `2.25.4` | `pom.xml` |
| [GHSA-6hg6-v5c8-fphq (CVE-2026-34477)](https://osv.dev/GHSA-6hg6-v5c8-fphq) | `org.apache.logging.log4j:log4j-core` | `2.14.1` | CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:L/SA:N | `2.25.4` | `pom.xml` |
| [GHSA-7rjr-3q55-vv33 (CVE-2021-45046)](https://osv.dev/GHSA-7rjr-3q55-vv33) | `org.apache.logging.log4j:log4j-core` | `2.14.1` | CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H | `2.12.2, 2.16.0, 2.3.1` | `pom.xml` |
| [GHSA-8489-44mv-ggj8 (CVE-2021-44832)](https://osv.dev/GHSA-8489-44mv-ggj8) | `org.apache.logging.log4j:log4j-core` | `2.14.1` | CVSS:3.1/AV:N/AC:H/PR:H/UI:N/S:U/C:H/I:H/A:H | `2.12.4, 2.17.1, 2.3.2` | `pom.xml` |
| [GHSA-h383-gmxw-35v2 (CVE-2026-34479)](https://osv.dev/GHSA-h383-gmxw-35v2) | `org.apache.logging.log4j:log4j-core` | `2.14.1` | CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:N/VI:N/VA:N/SC:N/SI:L/SA:N | `2.25.4` | `pom.xml` |
| [GHSA-jfh8-c2jp-5v3q (CVE-2021-44228)](https://osv.dev/GHSA-jfh8-c2jp-5v3q) | `org.apache.logging.log4j:log4j-core` | `2.14.1` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H/E:H | `2.12.2, 2.15.0, 2.3.1` | `pom.xml` |
| [GHSA-p6xc-xr62-6r2g (CVE-2021-45105)](https://osv.dev/GHSA-p6xc-xr62-6r2g) | `org.apache.logging.log4j:log4j-core` | `2.14.1` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:N/I:N/A:H | `2.12.3, 2.17.0, 2.3.1` | `pom.xml` |
| [GHSA-vc5p-v9hr-52mj (CVE-2025-68161)](https://osv.dev/GHSA-vc5p-v9hr-52mj) | `org.apache.logging.log4j:log4j-core` | `2.14.1` | CVSS:4.0/AV:N/AC:H/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:L/SA:N | `2.25.3` | `pom.xml` |
| [GHSA-3mc7-4q67-w48m (CVE-2022-25857)](https://osv.dev/GHSA-3mc7-4q67-w48m) | `org.yaml:snakeyaml` | `1.27` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H | `1.31` | `pom.xml` |
| [GHSA-98wm-3w3q-mw94 (CVE-2022-38751)](https://osv.dev/GHSA-98wm-3w3q-mw94) | `org.yaml:snakeyaml` | `1.27` | CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H | `1.31` | `pom.xml` |
| [GHSA-9w3m-gqgf-c4p9 (CVE-2022-38752)](https://osv.dev/GHSA-9w3m-gqgf-c4p9) | `org.yaml:snakeyaml` | `1.27` | CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H | `1.32` | `pom.xml` |
| [GHSA-c4r9-r8fh-9vj2 (CVE-2022-38749)](https://osv.dev/GHSA-c4r9-r8fh-9vj2) | `org.yaml:snakeyaml` | `1.27` | CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:N/I:N/A:H | `1.31` | `pom.xml` |
| [GHSA-hhhw-99gj-p3c3 (CVE-2022-38750)](https://osv.dev/GHSA-hhhw-99gj-p3c3) | `org.yaml:snakeyaml` | `1.27` | CVSS:3.1/AV:L/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H | `1.31` | `pom.xml` |
| [GHSA-mjmj-j48q-9wg2 (CVE-2022-1471)](https://osv.dev/GHSA-mjmj-j48q-9wg2) | `org.yaml:snakeyaml` | `1.27` | CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:L | `2.0` | `pom.xml` |
| [GHSA-w37g-rhq8-7m4j (CVE-2022-41854)](https://osv.dev/GHSA-w37g-rhq8-7m4j) | `org.yaml:snakeyaml` | `1.27` | CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:N/A:H | `1.32` | `pom.xml` |

## FasterXML/jackson-databind

Commit: `4aebf76b3dabfd8ebca48c610094186b6ce9d02e`  
Scan time: 2026-12-13T09:32:35+00:00

OSV-Scanner found no known advisory matches among 6 extracted package records at scan time. This bounded manifest scan is not a guarantee that the project has no security issues.

## apache/commons-text

Commit: `e11ec46d5cd8731e5f02568cdbaf752503a47204`  
Scan time: 2026-12-13T09:32:40+00:00

OSV-Scanner found no known advisory matches among 11 extracted package records at scan time. This bounded manifest scan is not a guarantee that the project has no security issues.

## apache/commons-io

Commit: `c70a6d1dd04f73de5663039ffcc7c04b70c11f80`  
Scan time: 2026-12-13T09:32:43+00:00

OSV-Scanner found no known advisory matches among 8 extracted package records at scan time. This bounded manifest scan is not a guarantee that the project has no security issues.

## apache/logging-log4j2

Commit: `d0f71b6b012e20ab418596d1032be91f39cc3bfb`  
Scan time: 2026-12-13T09:32:48+00:00

OSV-Scanner matched 14 known advisories among 542 extracted package records. These are dependency-version matches and do not establish runtime reachability; review module scope and linked advisories.

| Advisory | Package | Version | CVSS vector | Fixed version | Source |
|---|---|---:|---|---|---|
| [GHSA-2qrg-x229-3v8q (CVE-2019-17571)](https://osv.dev/GHSA-2qrg-x229-3v8q) | `log4j:log4j` | `1.2.17` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H | `—` | `log4j-core-its/pom.xml` |
| [GHSA-65fg-84f6-3jq3 (CVE-2022-23305)](https://osv.dev/GHSA-65fg-84f6-3jq3) | `log4j:log4j` | `1.2.17` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H | `—` | `log4j-core-its/pom.xml` |
| [GHSA-f7vh-qwp3-x37m (CVE-2022-23307)](https://osv.dev/GHSA-f7vh-qwp3-x37m) | `log4j:log4j` | `1.2.17` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H | `—` | `log4j-core-its/pom.xml` |
| [GHSA-fp5r-v3w9-4333 (CVE-2021-4104)](https://osv.dev/GHSA-fp5r-v3w9-4333) | `log4j:log4j` | `1.2.17` | CVSS:3.1/AV:N/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H | `—` | `log4j-core-its/pom.xml` |
| [GHSA-vp98-w2p3-mv35 (CVE-2023-26464)](https://osv.dev/GHSA-vp98-w2p3-mv35) | `log4j:log4j` | `1.2.17` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H | `2.0` | `log4j-core-its/pom.xml` |
| [GHSA-w9p3-5cr8-m3jj (CVE-2022-23302)](https://osv.dev/GHSA-w9p3-5cr8-m3jj) | `log4j:log4j` | `1.2.17` | CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H | `—` | `log4j-core-its/pom.xml` |
| [GHSA-jhq6-gfmj-v8fx (CVE-2026-10532)](https://osv.dev/GHSA-jhq6-gfmj-v8fx) | `ch.qos.logback:logback-core` | `1.3.16` | CVSS:4.0/AV:N/AC:H/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N/E:P/RE:M/U:Green | `1.5.34` | `log4j-perf-test/pom.xml` |
| [GHSA-p47f-322f-whfh (CVE-2026-9828)](https://osv.dev/GHSA-p47f-322f-whfh) | `ch.qos.logback:logback-core` | `1.3.16` | CVSS:4.0/AV:L/AC:H/AT:P/PR:N/UI:N/VC:L/VI:L/VA:N/SC:L/SI:L/SA:N/E:P/RE:L/U:Green | `1.5.33` | `log4j-perf-test/pom.xml` |
| [GHSA-qqpg-mvqg-649v (CVE-2026-1225)](https://osv.dev/GHSA-qqpg-mvqg-649v) | `ch.qos.logback:logback-core` | `1.3.16` | CVSS:4.0/AV:L/AC:H/AT:P/PR:H/UI:N/VC:L/VI:L/VA:L/SC:L/SI:L/SA:L | `1.5.25` | `log4j-perf-test/pom.xml` |
| [GHSA-rc42-6c7j-7h5r (CVE-2025-22235)](https://osv.dev/GHSA-rc42-6c7j-7h5r) | `org.springframework.boot:spring-boot` | `2.7.18` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:L | `3.3.11, 3.4.5` | `log4j-spring-boot/pom.xml` |
| [GHSA-wwpq-f5c3-7hvx (CVE-2026-40973)](https://osv.dev/GHSA-wwpq-f5c3-7hvx) | `org.springframework.boot:spring-boot` | `2.7.18` | CVSS:3.1/AV:L/AC:H/PR:L/UI:N/S:U/C:H/I:H/A:H | `3.5.14, 4.0.6` | `log4j-spring-boot/pom.xml` |
| [GHSA-659m-px2c-25wj (CVE-2026-41848)](https://osv.dev/GHSA-659m-px2c-25wj) | `org.springframework:spring-core` | `5.3.39` | CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:L | `6.2.19, 7.0.8` | `log4j-spring-boot/pom.xml` |
| [GHSA-jmp9-x22r-554x (CVE-2025-41249)](https://osv.dev/GHSA-jmp9-x22r-554x) | `org.springframework:spring-core` | `5.3.39` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N | `6.2.11` | `log4j-spring-boot/pom.xml` |
| [GHSA-ggg2-9786-hwc8 (CVE-2026-41001)](https://osv.dev/GHSA-ggg2-9786-hwc8) | `org.springframework.boot:spring-boot-autoconfigure` | `2.7.18` | CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:L/I:L/A:L | `3.5.15, 4.0.7` | `log4j-spring-cloud-config-client/pom.xml` |

## square/okhttp

Commit: `86886b5856552ad9f2a1276521b39ca8d767da8a`  
Scan time: 2026-12-13T09:32:51+00:00

OSV-Scanner found no known advisory matches among 4 extracted package records at scan time. This bounded manifest scan is not a guarantee that the project has no security issues.

## google/guava

Commit: `c4f943ce26a7e84c3c37ddbe2e76116f88305541`  
Scan time: 2026-12-13T09:32:56+00:00

OSV-Scanner found no known advisory matches among 17 extracted package records at scan time. This bounded manifest scan is not a guarantee that the project has no security issues.

## Scope and limits

- Repositories are shallow-cloned from their default branches; results are tied to the commit shown above.
- The score covers supported dependency manifests/lockfiles found in each repository. Maven dependency resolution is disabled to keep this ten-repo run quick; transitive dependencies are not included unless explicitly declared in a scanned file.
- The scanner checks dependency advisories, not every source-code vulnerability or whether a vulnerable dependency path is reachable at runtime.
- Repository source is not sent to the local model. Only compact scanner findings and repository metadata are sent to the selected local provider. GitHub and OSV.dev are contacted to fetch repositories and vulnerability data.
- Results are cached for 24 hours per repository commit, scanner version, and scan format. Use `--refresh` to query OSV again.
