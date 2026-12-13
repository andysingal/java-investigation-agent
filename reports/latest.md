# Ten-repository Java dependency security scan

Generated: 2026-12-13 09:34 UTC  
Local model: `Ollama skipped (scan-only)`  
Vulnerability data: OSV-Scanner / OSV.dev

**Scorecard:** 10/10 repositories scanned · 656 package records · 15 advisory matches · 10 OSV cache hits · 0 summary cache hits
**Cost per run:** $0.00 in model/API charges (scan-only; Ollama was not invoked).

| Repository | Commit | Manifests | Package records | Findings | Scan status | Cache |
|---|---:|---:|---:|---:|---|---|
| [simplyi/springmvc-ws](https://github.com/simplyi/springmvc-ws) | `6133828787` | 1 | 15 | 1 | Findings | scan |
| [spring-projects/spring-petclinic](https://github.com/spring-projects/spring-petclinic) | `1a87d2987d` | 1 | 22 | 0 | No known matches | scan |
| [spring-petclinic/spring-petclinic-rest](https://github.com/spring-petclinic/spring-petclinic-rest) | `476026ae8b` | 1 | 26 | 0 | No known matches | scan |
| [apache/commons-lang](https://github.com/apache/commons-lang) | `9642c93f4b` | 1 | 5 | 0 | No known matches | scan |
| [FasterXML/jackson-databind](https://github.com/FasterXML/jackson-databind) | `4aebf76b3d` | 1 | 6 | 0 | No known matches | scan |
| [apache/commons-text](https://github.com/apache/commons-text) | `e11ec46d5c` | 1 | 11 | 0 | No known matches | scan |
| [apache/commons-io](https://github.com/apache/commons-io) | `c70a6d1dd0` | 1 | 8 | 0 | No known matches | scan |
| [apache/logging-log4j2](https://github.com/apache/logging-log4j2) | `d0f71b6b01` | 39 | 542 | 14 | Findings | scan |
| [square/okhttp](https://github.com/square/okhttp) | `86886b5856` | 1 | 4 | 0 | No known matches | scan |
| [google/guava](https://github.com/google/guava) | `c4f943ce26` | 14 | 17 | 0 | No known matches | scan |

> A clean result only means OSV-Scanner found no known advisory match in the package data it extracted. It is not a guarantee that the repository is secure.

## simplyi/springmvc-ws

Commit: `61338287871b7d6bc65524631d11906a8fd1aa5d`  
Scan time: 2026-12-13T09:32:21+00:00

OSV-Scanner matched 1 known advisories among 15 extracted package records. Review the advisory links and fixed versions below.

| Advisory | Package | Version | CVSS vector | Fixed version | Source |
|---|---|---:|---|---|---|
| [GHSA-c427-hjc3-wrfw (CVE-2019-17495)](https://osv.dev/GHSA-c427-hjc3-wrfw) | `io.springfox:springfox-swagger-ui` | `2.9.2` | CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H | `2.10.0` | `pom.xml` |

## spring-projects/spring-petclinic

Commit: `1a87d2987d2cb7bd4247859db286b068cad1c40c`  
Scan time: 2026-12-13T09:32:26+00:00

OSV-Scanner found no known advisory matches among 22 extracted package records at scan time. This does not establish that the repository is secure.

## spring-petclinic/spring-petclinic-rest

Commit: `476026ae8bc519b197bc70d55f936b3c6449972d`  
Scan time: 2026-12-13T09:32:29+00:00

OSV-Scanner found no known advisory matches among 26 extracted package records at scan time. This does not establish that the repository is secure.

## apache/commons-lang

Commit: `9642c93f4bc74afbb73284c727eda244e13553b9`  
Scan time: 2026-12-13T09:32:32+00:00

OSV-Scanner found no known advisory matches among 5 extracted package records at scan time. This does not establish that the repository is secure.

## FasterXML/jackson-databind

Commit: `4aebf76b3dabfd8ebca48c610094186b6ce9d02e`  
Scan time: 2026-12-13T09:32:35+00:00

OSV-Scanner found no known advisory matches among 6 extracted package records at scan time. This does not establish that the repository is secure.

## apache/commons-text

Commit: `e11ec46d5cd8731e5f02568cdbaf752503a47204`  
Scan time: 2026-12-13T09:32:40+00:00

OSV-Scanner found no known advisory matches among 11 extracted package records at scan time. This does not establish that the repository is secure.

## apache/commons-io

Commit: `c70a6d1dd04f73de5663039ffcc7c04b70c11f80`  
Scan time: 2026-12-13T09:32:43+00:00

OSV-Scanner found no known advisory matches among 8 extracted package records at scan time. This does not establish that the repository is secure.

## apache/logging-log4j2

Commit: `d0f71b6b012e20ab418596d1032be91f39cc3bfb`  
Scan time: 2026-12-13T09:32:48+00:00

OSV-Scanner matched 14 known advisories among 542 extracted package records. Review the advisory links and fixed versions below.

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

OSV-Scanner found no known advisory matches among 4 extracted package records at scan time. This does not establish that the repository is secure.

## google/guava

Commit: `c4f943ce26a7e84c3c37ddbe2e76116f88305541`  
Scan time: 2026-12-13T09:32:56+00:00

OSV-Scanner found no known advisory matches among 17 extracted package records at scan time. This does not establish that the repository is secure.

## Scope and limits

- Repositories are shallow-cloned from their default branches; results are tied to the commit shown above.
- The score covers supported dependency manifests/lockfiles found in each repository. Maven dependency resolution is disabled to keep this ten-repo run quick; transitive dependencies are not included unless explicitly declared in a scanned file.
- The scanner checks dependency advisories, not every source-code vulnerability or whether a vulnerable dependency path is reachable at runtime.
- Repository source is not sent to Ollama. Only compact scanner findings and repository metadata are sent to the local Ollama server. GitHub and OSV.dev are contacted to fetch repositories and vulnerability data.
- Results are cached for 24 hours per repository commit, scanner version, and scan format. Use `--refresh` to query OSV again.
