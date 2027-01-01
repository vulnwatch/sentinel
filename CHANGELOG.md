# Changelog

## [0.38.0](https://github.com/vulnwatch/sentinel/compare/v0.37.0...v0.38.0) (2027-01-01)


### Features

* date Git shipped builds by the Products of covering tracks ([#1591](https://github.com/vulnwatch/sentinel/issues/1591)) ([65bdb3f](https://github.com/vulnwatch/sentinel/commit/65bdb3ff6e5ae0462afa89fd24d6a4408ad80f7c)), refs [#1590](https://github.com/vulnwatch/sentinel/issues/1590)

## [0.37.0](https://github.com/vulnwatch/sentinel/compare/v0.36.0...v0.37.0) (2026-12-31)


### Features

* record Git Product releases from shipped build changelogs ([#1589](https://github.com/vulnwatch/sentinel/issues/1589)) ([26653a3](https://github.com/vulnwatch/sentinel/commit/26653a371bb47c925e76b5fe2a2837fd7576829b)), refs [#1586](https://github.com/vulnwatch/sentinel/issues/1586)


### Bug Fixes

* bind the unbounded ID sets of Git release queries as one array ([#1587](https://github.com/vulnwatch/sentinel/issues/1587)) ([d124428](https://github.com/vulnwatch/sentinel/commit/d124428fad90b32bd8becfa3ff0ec6fa1fa4c296)), refs [#1585](https://github.com/vulnwatch/sentinel/issues/1585)

## [0.36.0](https://github.com/vulnwatch/sentinel/compare/v0.35.1...v0.36.0) (2026-12-30)


### ⚠ BREAKING CHANGES

* observe the qa milestone of Git tracks ([#1573](https://github.com/vulnwatch/sentinel/issues/1573))
* expose the pull requests and milestones of Git tracks ([#1560](https://github.com/vulnwatch/sentinel/issues/1560))

### Features

* accelerate Git track release detection with pull request events ([#1578](https://github.com/vulnwatch/sentinel/issues/1578)) ([03dccef](https://github.com/vulnwatch/sentinel/commit/03dccef08703fde11b09ae2dd1399d21fee077ba))
* detect Product releases of Git tracks ([#1572](https://github.com/vulnwatch/sentinel/issues/1572)) ([d55d501](https://github.com/vulnwatch/sentinel/commit/d55d501b2f885ab9bd7f187018a96c83ed174e93)), refs [#1567](https://github.com/vulnwatch/sentinel/issues/1567)
* detect submissions, delivery, and fixes of Git tracks ([#1557](https://github.com/vulnwatch/sentinel/issues/1557)) ([4d711e0](https://github.com/vulnwatch/sentinel/commit/4d711e04c4b39ebd15bb7ccf16a16ebdb2083007)), refs [#1554](https://github.com/vulnwatch/sentinel/issues/1554)
* expose the pull requests and milestones of Git tracks ([#1560](https://github.com/vulnwatch/sentinel/issues/1560)) ([c8f6886](https://github.com/vulnwatch/sentinel/commit/c8f6886f76db0e87d92719190dfda1b40bf19f4e))
* observe the qa milestone of Git tracks ([#1573](https://github.com/vulnwatch/sentinel/issues/1573)) ([36f9062](https://github.com/vulnwatch/sentinel/commit/36f90623b3d2c2c455d68477bc2cbe1e1e79afb0)), refs [#1568](https://github.com/vulnwatch/sentinel/issues/1568)
* read package changelogs and pull requests from src.suse.de ([#1556](https://github.com/vulnwatch/sentinel/issues/1556)) ([1211eff](https://github.com/vulnwatch/sentinel/commit/1211eff708e7d4c200505aa7202f2dc82c22b049)), refs [#1553](https://github.com/vulnwatch/sentinel/issues/1553)
* read zstd and SHA-512 Product repositories ([#1571](https://github.com/vulnwatch/sentinel/issues/1571)) ([6b18f34](https://github.com/vulnwatch/sentinel/commit/6b18f34c3cc741d3bbb64431c8f6032e7cd48077)), refs [#1566](https://github.com/vulnwatch/sentinel/issues/1566)
* record Git shipped builds of the flavors of a package ([#1583](https://github.com/vulnwatch/sentinel/issues/1583)) ([2a3d997](https://github.com/vulnwatch/sentinel/commit/2a3d9975868527fc889ac3b130fd8bb2eb7f0ad6))


### Bug Fixes

* recover workers from a silent broker connection loss ([#1534](https://github.com/vulnwatch/sentinel/issues/1534)) ([c2173a3](https://github.com/vulnwatch/sentinel/commit/c2173a333e7111436ade41c7be89fc6af270887e))


### Dependencies

* **deps:** Update dependency fastapi to v0.168.3 ([#1536](https://github.com/vulnwatch/sentinel/issues/1536)) ([f5d57e8](https://github.com/vulnwatch/sentinel/commit/f5d57e8a88a3c2ef0cf8f31801ae1408246c34b9))
* **deps:** Update python:3.15-slim Docker digest to 0f67aa5 ([#1528](https://github.com/vulnwatch/sentinel/issues/1528)) ([994534a](https://github.com/vulnwatch/sentinel/commit/994534a70d236129cbcbd6c27dbdc5afe27414d9))

## [0.35.1](https://github.com/vulnwatch/sentinel/compare/v0.35.0...v0.35.1) (2026-12-23)


### Bug Fixes

* attribute advisories to the codestream that built them ([#1527](https://github.com/vulnwatch/sentinel/issues/1527)) ([4b0cee0](https://github.com/vulnwatch/sentinel/commit/4b0cee035e16f580baa77abd3375f5c905c96f34)), closes [#1526](https://github.com/vulnwatch/sentinel/issues/1526)
* record consumer_ready before captured messages ([#1525](https://github.com/vulnwatch/sentinel/issues/1525)) ([3efe837](https://github.com/vulnwatch/sentinel/commit/3efe8371d9bcdb67203068cf44f4ced952339740)), closes [#1524](https://github.com/vulnwatch/sentinel/issues/1524)


### Dependencies

* **deps:** Lock file maintenance ([#1518](https://github.com/vulnwatch/sentinel/issues/1518)) ([b8f5d29](https://github.com/vulnwatch/sentinel/commit/b8f5d2916d692f87d27f002fc9a0e5243615f3cb))
* **deps:** Update python minor and patch dependencies ([#1494](https://github.com/vulnwatch/sentinel/issues/1494)) ([3025eda](https://github.com/vulnwatch/sentinel/commit/3025eda67e839ac564a4f6f5df40a1a599fa54c3))
* **deps:** Update python minor and patch dependencies ([#1511](https://github.com/vulnwatch/sentinel/issues/1511)) ([6b2e3a9](https://github.com/vulnwatch/sentinel/commit/6b2e3a9f7b977bf2af090fd1413b8b873597463e))
* **deps:** Update python minor and patch dependencies ([#1516](https://github.com/vulnwatch/sentinel/issues/1516)) ([22e337d](https://github.com/vulnwatch/sentinel/commit/22e337d0dbef404e0ac20b3371ea99c9b2c97271))
* **deps:** Update python:3.15-slim Docker digest to 614f360 ([#1514](https://github.com/vulnwatch/sentinel/issues/1514)) ([cdc4970](https://github.com/vulnwatch/sentinel/commit/cdc4970a5b863f90c1a46f5053857efe9cd42af5))

## [0.35.0](https://github.com/vulnwatch/sentinel/compare/v0.34.0...v0.35.0) (2026-12-16)


### ⚠ BREAKING CHANGES

* record Product releases from the builds that Product pools ship ([#1504](https://github.com/vulnwatch/sentinel/issues/1504))

### Features

* record Product releases from the builds that Product pools ship ([#1504](https://github.com/vulnwatch/sentinel/issues/1504)) ([c2a5f3b](https://github.com/vulnwatch/sentinel/commit/c2a5f3b3ef7f3e51a505a56a5429cb8420a01aee)), closes [#1502](https://github.com/vulnwatch/sentinel/issues/1502)

## [0.34.0](https://github.com/vulnwatch/sentinel/compare/v0.33.0...v0.34.0) (2026-12-15)


### ⚠ BREAKING CHANGES

* record the evidence of Product releases ([#1493](https://github.com/vulnwatch/sentinel/issues/1493))

### Features

* add IBS release request and project metadata reads ([#1497](https://github.com/vulnwatch/sentinel/issues/1497)) ([7568fc6](https://github.com/vulnwatch/sentinel/commit/7568fc67d40e529ccaf39d0d1a327fd65fa22e29)), closes [#1496](https://github.com/vulnwatch/sentinel/issues/1496)
* record Product releases from IBS track and GA evidence ([#1498](https://github.com/vulnwatch/sentinel/issues/1498)) ([65fd9fe](https://github.com/vulnwatch/sentinel/commit/65fd9fee9b8bdc90a52e11e01b78cf0945ee280d))
* record the evidence of Product releases ([#1493](https://github.com/vulnwatch/sentinel/issues/1493)) ([296e6b6](https://github.com/vulnwatch/sentinel/commit/296e6b68f4c7a7acac5f205f1c82aeda3bbf4d80)), closes [#1492](https://github.com/vulnwatch/sentinel/issues/1492)


### Bug Fixes

* ignore NVD Source API records it counts but never returns ([#1478](https://github.com/vulnwatch/sentinel/issues/1478)) ([51168b8](https://github.com/vulnwatch/sentinel/commit/51168b877487012e8224d25b002206e5bae143bb))


### Dependencies

* **deps:** Lock file maintenance ([#1488](https://github.com/vulnwatch/sentinel/issues/1488)) ([c877952](https://github.com/vulnwatch/sentinel/commit/c877952710f0161caac81257ea03c7434bd4901a))
* **deps:** Update dependency fastapi to v0.165.2 ([#1486](https://github.com/vulnwatch/sentinel/issues/1486)) ([971c47f](https://github.com/vulnwatch/sentinel/commit/971c47fa41feee2fdd03ca1cb67ba62267330d79))
* **deps:** Update python minor and patch dependencies ([#1469](https://github.com/vulnwatch/sentinel/issues/1469)) ([2c8542b](https://github.com/vulnwatch/sentinel/commit/2c8542be3fe47c9325dd4e70465d60543e8d3511))
* **deps:** Update python minor and patch dependencies ([#1480](https://github.com/vulnwatch/sentinel/issues/1480)) ([e6ee10a](https://github.com/vulnwatch/sentinel/commit/e6ee10a4aa9f9ad961bff953deb50133ac823fab))
* **deps:** Update python:3.15-slim Docker digest to b70a7fb ([#1479](https://github.com/vulnwatch/sentinel/issues/1479)) ([b37cae8](https://github.com/vulnwatch/sentinel/commit/b37cae81b2fd0c51f9e92025b7d4971ec036b41c))

## [0.33.0](https://github.com/vulnwatch/sentinel/compare/v0.32.2...v0.33.0) (2026-12-10)


### Features

* create the CNA rows before their first CVE ([#1463](https://github.com/vulnwatch/sentinel/issues/1463)) ([b2f08f5](https://github.com/vulnwatch/sentinel/commit/b2f08f5c4b2bd349c2743db84e0f4d0c8a080082))


### Bug Fixes

* backfill the MITRE record of CVEs that other sources create ([#1466](https://github.com/vulnwatch/sentinel/issues/1466)) ([9f12e32](https://github.com/vulnwatch/sentinel/commit/9f12e325bc066aeb7daa901a0569f93056b43502))

## [0.32.2](https://github.com/vulnwatch/sentinel/compare/v0.32.1...v0.32.2) (2026-12-09)


### Bug Fixes

* load the profile of a user who assigned their own role ([#1459](https://github.com/vulnwatch/sentinel/issues/1459)) ([4cd7114](https://github.com/vulnwatch/sentinel/commit/4cd711430030bdd9d7bb26bdddb05cd8e6ba8ea0)), closes [#1458](https://github.com/vulnwatch/sentinel/issues/1458)


### Dependencies

* **deps:** Update dependency bcrypt to v5.1.0 ([#1450](https://github.com/vulnwatch/sentinel/issues/1450)) ([60d666a](https://github.com/vulnwatch/sentinel/commit/60d666a74210a83289de634f6d32bac4305c48de))
* **deps:** Update dependency cryptography to v51 ([#1454](https://github.com/vulnwatch/sentinel/issues/1454)) ([a08b1aa](https://github.com/vulnwatch/sentinel/commit/a08b1aa5e93b21a5692bdd76bd24041f383bc843))

## [0.32.1](https://github.com/vulnwatch/sentinel/compare/v0.32.0...v0.32.1) (2026-12-09)


### Bug Fixes

* drop link-only package aliases from the CPE mapping ([#1455](https://github.com/vulnwatch/sentinel/issues/1455)) ([54449e8](https://github.com/vulnwatch/sentinel/commit/54449e8e339ff86d1b1770f8f0d36b837f49be59)), closes [#953](https://github.com/vulnwatch/sentinel/issues/953)


### Dependencies

* **deps:** Lock file maintenance ([#1441](https://github.com/vulnwatch/sentinel/issues/1441)) ([e7b1ef4](https://github.com/vulnwatch/sentinel/commit/e7b1ef46ad447b3d820b78ea90f1659a1062d87a))
* **deps:** Update dependency aiormq to v7.2.6 ([#1443](https://github.com/vulnwatch/sentinel/issues/1443)) ([0e393b9](https://github.com/vulnwatch/sentinel/commit/0e393b95f4020f76f0f2da97090402d030d584a3))
* **deps:** Update python:3.15-slim Docker digest to 41ffdbb ([#1447](https://github.com/vulnwatch/sentinel/issues/1447)) ([0c47b51](https://github.com/vulnwatch/sentinel/commit/0c47b5115bd33477c17761f786a2dfac5ec7d818))

## [0.32.0](https://github.com/vulnwatch/sentinel/compare/v0.31.0...v0.32.0) (2026-12-06)


### ⚠ BREAKING CHANGES

* return 503 when Unlock User cannot clear the lockout ([#1440](https://github.com/vulnwatch/sentinel/issues/1440))
* reserve the usernames that user filters read as keywords ([#1434](https://github.com/vulnwatch/sentinel/issues/1434))
* reserve the usernames that read as a user UUID ([#1431](https://github.com/vulnwatch/sentinel/issues/1431))

### Features

* reserve the usernames that read as a user UUID ([#1431](https://github.com/vulnwatch/sentinel/issues/1431)) ([88f46d8](https://github.com/vulnwatch/sentinel/commit/88f46d86ec65a927fed08dfdd75211580ead20df)), closes [#1430](https://github.com/vulnwatch/sentinel/issues/1430)
* reserve the usernames that user filters read as keywords ([#1434](https://github.com/vulnwatch/sentinel/issues/1434)) ([ab75a2e](https://github.com/vulnwatch/sentinel/commit/ab75a2e731ec2ca6d44c70079ae7b84506b287ec))


### Bug Fixes

* return 503 when Unlock User cannot clear the lockout ([#1440](https://github.com/vulnwatch/sentinel/issues/1440)) ([87f4a05](https://github.com/vulnwatch/sentinel/commit/87f4a05ada377167957933307e1cf8fc1ceff7c6)), closes [#1439](https://github.com/vulnwatch/sentinel/issues/1439)


### Dependencies

* **deps:** Update dependency httpx to v0.29.0 ([#1435](https://github.com/vulnwatch/sentinel/issues/1435)) ([2379845](https://github.com/vulnwatch/sentinel/commit/237984570f726c919424aebab94c9b6198909a84))
* **deps:** Update dependency uvicorn to v0.55.0 ([#1437](https://github.com/vulnwatch/sentinel/issues/1437)) ([9be6649](https://github.com/vulnwatch/sentinel/commit/9be6649ee71e045fa807e30c9a88c7073e681a72))

## [0.31.0](https://github.com/vulnwatch/sentinel/compare/v0.30.0...v0.31.0) (2026-12-02)


### Features

* list the users who are the assignee of a visible Ticket ([#1426](https://github.com/vulnwatch/sentinel/issues/1426)) ([35e0ca5](https://github.com/vulnwatch/sentinel/commit/35e0ca5dab710d7d8ce9aa05f27070036ec04cd5))
* read the maintainer workbench of another user ([#1429](https://github.com/vulnwatch/sentinel/issues/1429)) ([43fc9c4](https://github.com/vulnwatch/sentinel/commit/43fc9c404ea1271650a3fc63b6eb51f598a82de0)), closes [#1424](https://github.com/vulnwatch/sentinel/issues/1424)


### Bug Fixes

* make the no-retry policy of the application Redis clients explicit ([#1417](https://github.com/vulnwatch/sentinel/issues/1417)) ([29849d0](https://github.com/vulnwatch/sentinel/commit/29849d03eb47ccd084cd7d8e310784bb83b4e309))


### Dependencies

* **deps:** refresh the lock and drop the redis 8.1.0 exclusion ([#1410](https://github.com/vulnwatch/sentinel/issues/1410)) ([ca58166](https://github.com/vulnwatch/sentinel/commit/ca5816660a8d4ebb874201405b39124970f9ea33)), closes [#1409](https://github.com/vulnwatch/sentinel/issues/1409)
* **deps:** Update dependency swagger-ui-dist to v5.36.0 ([#1412](https://github.com/vulnwatch/sentinel/issues/1412)) ([eab2612](https://github.com/vulnwatch/sentinel/commit/eab26126a274ada95c42b5a4fde46b6f119d0f34))

## [0.30.0](https://github.com/vulnwatch/sentinel/compare/v0.29.0...v0.30.0) (2026-11-30)


### ⚠ BREAKING CHANGES

* CVESummary, the cve of each TicketSummary returned by GET /api/v1/tickets, no longer has the description member.

### Features

* give a Ticket its own text and drop list descriptions ([#1408](https://github.com/vulnwatch/sentinel/issues/1408)) ([abd535f](https://github.com/vulnwatch/sentinel/commit/abd535f884b0c6dd9a8d2d2ca2e2a7c81b28b438))
* list the signed-in user's own Ticket audit events ([#1396](https://github.com/vulnwatch/sentinel/issues/1396)) ([7a23555](https://github.com/vulnwatch/sentinel/commit/7a235556e35e05a1915294be5fa64734da4b96e6))


### Bug Fixes

* record who reopens an Ignored Ticket in its audit log ([#1398](https://github.com/vulnwatch/sentinel/issues/1398)) ([5903670](https://github.com/vulnwatch/sentinel/commit/59036707804f961b0d721a82e72273562f95182c))


### Dependencies

* **deps:** Update dependency pydantic to v2.14.4 ([#1381](https://github.com/vulnwatch/sentinel/issues/1381)) ([937315e](https://github.com/vulnwatch/sentinel/commit/937315e4e2ac925fade60dc4bdfd4fc12c4d01a2))
* **deps:** Update dependency swagger-ui-dist to v5.35.1 ([#1382](https://github.com/vulnwatch/sentinel/issues/1382)) ([124da75](https://github.com/vulnwatch/sentinel/commit/124da7511937700209b204270a78204073e0052d))
* **deps:** Update python:3.15-slim Docker digest to 08a4c22 ([#1388](https://github.com/vulnwatch/sentinel/issues/1388)) ([eabc45e](https://github.com/vulnwatch/sentinel/commit/eabc45e7010f71cc80da2644ab4fb42480fb0ba0))

## [0.29.0](https://github.com/vulnwatch/sentinel/compare/v0.28.1...v0.29.0) (2026-11-26)


### Features

* add the Bugzilla needinfo count endpoint ([#1379](https://github.com/vulnwatch/sentinel/issues/1379)) ([cc8cff2](https://github.com/vulnwatch/sentinel/commit/cc8cff260e121c88f91e3866fafcc59451461aad))


### Dependencies

* **deps:** Update dependency fastapi to v0.165.0 ([#1365](https://github.com/vulnwatch/sentinel/issues/1365)) ([1c66ce2](https://github.com/vulnwatch/sentinel/commit/1c66ce23a12c5c06dc84da054517e3cd3df73bb0))

## [0.28.1](https://github.com/vulnwatch/sentinel/compare/v0.28.0...v0.28.1) (2026-11-25)


### Bug Fixes

* bound the Git worker's clone and state its resources ([#1360](https://github.com/vulnwatch/sentinel/issues/1360)) ([ce91b6b](https://github.com/vulnwatch/sentinel/commit/ce91b6b690557547288eb2d9ea72985c9130481a)), closes [#1357](https://github.com/vulnwatch/sentinel/issues/1357)
* carry X-Request-ID and request_id on unhandled 500s ([#1363](https://github.com/vulnwatch/sentinel/issues/1363)) ([7d0efbb](https://github.com/vulnwatch/sentinel/commit/7d0efbbb9d591f10f3f63df61992483f2bdf3cf1))
* continue the IBS release scan past a deleted release package ([#1352](https://github.com/vulnwatch/sentinel/issues/1352)) ([2473010](https://github.com/vulnwatch/sentinel/commit/24730108f192476ba9323b63852829d9cec7625f))
* end the progress of an SR whose incident package IBS deleted ([#1350](https://github.com/vulnwatch/sentinel/issues/1350)) ([e158f16](https://github.com/vulnwatch/sentinel/commit/e158f16cd61248f11db4dd11b183a91da4cc0392))
* replace git's automatic maintenance with a bounded repack ([#1359](https://github.com/vulnwatch/sentinel/issues/1359)) ([453dcee](https://github.com/vulnwatch/sentinel/commit/453dcee4ab8cac7113b9f134ee30ffb5d16d3660))


### Dependencies

* **deps:** Lock file maintenance ([#1346](https://github.com/vulnwatch/sentinel/issues/1346)) ([2ac288f](https://github.com/vulnwatch/sentinel/commit/2ac288f3baa987450058c3abef8ee2860bbe2979))
* **deps:** Update dependency swagger-ui-dist to v5.35.0 ([#1343](https://github.com/vulnwatch/sentinel/issues/1343)) ([96fe38c](https://github.com/vulnwatch/sentinel/commit/96fe38c128771865ff3c5b2a85fe083b0319f242))
* **deps:** Update python minor and patch dependencies ([#1332](https://github.com/vulnwatch/sentinel/issues/1332)) ([1923db1](https://github.com/vulnwatch/sentinel/commit/1923db1eb369bfe02f2f6cdd87660c0cac250509))
* **deps:** Update python:3.15-slim Docker digest to 63bb298 ([#1353](https://github.com/vulnwatch/sentinel/issues/1353)) ([e730ebe](https://github.com/vulnwatch/sentinel/commit/e730ebef3c9a14802f43f5d7bada9e20c2864608))

## [0.28.0](https://github.com/vulnwatch/sentinel/compare/v0.27.0...v0.28.0) (2026-11-19)


### Features

* search the source package names that SMELT maintains ([#1339](https://github.com/vulnwatch/sentinel/issues/1339)) ([cf6f840](https://github.com/vulnwatch/sentinel/commit/cf6f84074f591380c3e985f63db8b9a044816ed9))


### Bug Fixes

* accept the package names that end with a plus sign ([#1341](https://github.com/vulnwatch/sentinel/issues/1341)) ([09f68e6](https://github.com/vulnwatch/sentinel/commit/09f68e63a5010abe14013444cc19b5a82efb95e0))

## [0.27.0](https://github.com/vulnwatch/sentinel/compare/v0.26.0...v0.27.0) (2026-11-18)


### Features

* add a reader and a Product below its threshold to the dataset ([#1333](https://github.com/vulnwatch/sentinel/issues/1333)) ([ded1efc](https://github.com/vulnwatch/sentinel/commit/ded1efc089953aa2ece275e55c68ad3de58226d6))

## [0.26.0](https://github.com/vulnwatch/sentinel/compare/v0.25.0...v0.26.0) (2026-11-17)


### Features

* calculate the Base score of a CVSS vector without storing it ([#1328](https://github.com/vulnwatch/sentinel/issues/1328)) ([a20385b](https://github.com/vulnwatch/sentinel/commit/a20385b31ac066ed8eaea0804ebd51ed7e512a31)), closes [#1327](https://github.com/vulnwatch/sentinel/issues/1327)

## [0.25.0](https://github.com/vulnwatch/sentinel/compare/v0.24.0...v0.25.0) (2026-11-16)


### Features

* add the SUSE Bugzilla bug-reference fetcher ([#1323](https://github.com/vulnwatch/sentinel/issues/1323)) ([360e8a6](https://github.com/vulnwatch/sentinel/commit/360e8a658ff6aa15ba38ed82011cddbca656a23d)), closes [#1322](https://github.com/vulnwatch/sentinel/issues/1322)

## [0.24.0](https://github.com/vulnwatch/sentinel/compare/v0.23.1...v0.24.0) (2026-11-16)


### ⚠ BREAKING CHANGES

* reject a fetcher schedule that never fires ([#1312](https://github.com/vulnwatch/sentinel/issues/1312))

### Bug Fixes

* accept the SMELT IBS maintenance process type ([#1319](https://github.com/vulnwatch/sentinel/issues/1319)) ([f009ab1](https://github.com/vulnwatch/sentinel/commit/f009ab1a9dc9009188fc1524ec5e825a35ba3f64))
* diff an IBS request whose source link conflicts at its base ([#1317](https://github.com/vulnwatch/sentinel/issues/1317)) ([45cba5f](https://github.com/vulnwatch/sentinel/commit/45cba5f79c6b7305d5f315cf4efa8b8cb6066192)), closes [#1307](https://github.com/vulnwatch/sentinel/issues/1307)
* disable Celery result expiry and reject a result backend ([#1313](https://github.com/vulnwatch/sentinel/issues/1313)) ([6cfe2c5](https://github.com/vulnwatch/sentinel/commit/6cfe2c5b6342b8ec02dafe4a8e6e03fe30d3141c))
* expire obsolete scheduled fetcher runs ([#1311](https://github.com/vulnwatch/sentinel/issues/1311)) ([6204d5a](https://github.com/vulnwatch/sentinel/commit/6204d5a7553131dfe09770f3eae5c769d41cf696))
* reject a fetcher schedule that never fires ([#1312](https://github.com/vulnwatch/sentinel/issues/1312)) ([23ea914](https://github.com/vulnwatch/sentinel/commit/23ea9147b46b921f2e0530119d4ecf41907b6274))


### Dependencies

* **deps:** Lock file maintenance ([#1315](https://github.com/vulnwatch/sentinel/issues/1315)) ([3e796bc](https://github.com/vulnwatch/sentinel/commit/3e796bc32ed9b525020917a143899ca2bd20909c))
* **deps:** Update dependency aio-pika to v10.2.3 ([#1314](https://github.com/vulnwatch/sentinel/issues/1314)) ([e80ac27](https://github.com/vulnwatch/sentinel/commit/e80ac2739efb69f3d1bb253a4b48c36926053ad8))
* **deps:** Update dependency fastapi to v0.162.2 ([#1304](https://github.com/vulnwatch/sentinel/issues/1304)) ([ca5289d](https://github.com/vulnwatch/sentinel/commit/ca5289d603b611df590e27941f2cee50531decb2))

## [0.23.1](https://github.com/vulnwatch/sentinel/compare/v0.23.0...v0.23.1) (2026-11-14)


### Bug Fixes

* **deps:** Update dependency dnspython to v2.9.2 [SECURITY] ([#1300](https://github.com/vulnwatch/sentinel/issues/1300)) ([a54a875](https://github.com/vulnwatch/sentinel/commit/a54a87529595b6e0804e0913d2ba180c3e2d0d4e))


### Dependencies

* **deps:** Update dependency click to v8.5.1 ([#1296](https://github.com/vulnwatch/sentinel/issues/1296)) ([90ed7c9](https://github.com/vulnwatch/sentinel/commit/90ed7c956789f3b3b8105be27674d200b3185334))
* **deps:** Update python minor and patch dependencies ([#1277](https://github.com/vulnwatch/sentinel/issues/1277)) ([855cdb2](https://github.com/vulnwatch/sentinel/commit/855cdb2d523dec4f4707697fba60530fec996286))
* **deps:** upgrade Python runtime to 3.15 ([#1293](https://github.com/vulnwatch/sentinel/issues/1293)) ([a24bb6a](https://github.com/vulnwatch/sentinel/commit/a24bb6a344b2a4cfd3bb53483995ee5e6f77e219))

## [0.23.0](https://github.com/vulnwatch/sentinel/compare/v0.22.0...v0.23.0) (2026-11-12)


### Features

* show Slack profile pictures as user avatars ([#1286](https://github.com/vulnwatch/sentinel/issues/1286)) ([827ecbd](https://github.com/vulnwatch/sentinel/commit/827ecbd4f3952e9a80ced1953864eeb43aae0a11))


### Bug Fixes

* skip unaccepted release requests in the IBS release scan ([#1288](https://github.com/vulnwatch/sentinel/issues/1288)) ([5d0593e](https://github.com/vulnwatch/sentinel/commit/5d0593e2d0a8e6421cbca61185c55c55bc12c2a4))

## [0.22.0](https://github.com/vulnwatch/sentinel/compare/v0.21.0...v0.22.0) (2026-11-10)


### Features

* add excluded records and embargo states to the example dataset ([#1274](https://github.com/vulnwatch/sentinel/issues/1274)) ([057cc1b](https://github.com/vulnwatch/sentinel/commit/057cc1b1e9cd23341c553ec4126a1b70281f3177)), closes [#1272](https://github.com/vulnwatch/sentinel/issues/1272)
* add Ticket event types and affected versions to the dataset ([#1276](https://github.com/vulnwatch/sentinel/issues/1276)) ([b5da2f5](https://github.com/vulnwatch/sentinel/commit/b5da2f5b7fe6ac066219d96bf01cd4cae55de860))

## [0.21.0](https://github.com/vulnwatch/sentinel/compare/v0.20.0...v0.21.0) (2026-11-10)


### ⚠ BREAKING CHANGES

* let every viewer of a confidential Ticket list its access grants ([#1267](https://github.com/vulnwatch/sentinel/issues/1267))
* record why a Ticket is ignored ([#1257](https://github.com/vulnwatch/sentinel/issues/1257))

### Features

* expose who set the eligibility override of a Product and when ([#1269](https://github.com/vulnwatch/sentinel/issues/1269)) ([b35f66c](https://github.com/vulnwatch/sentinel/commit/b35f66c596adeb44c6a1ff3167e187e5a016a9b2))
* ignore the new Tickets of CNAs under the auto-ignore policy ([#1265](https://github.com/vulnwatch/sentinel/issues/1265)) ([3fc8e63](https://github.com/vulnwatch/sentinel/commit/3fc8e633e68d99a5e36a2adda7f8d723b9a175fb)), closes [#1252](https://github.com/vulnwatch/sentinel/issues/1252)
* let every viewer of a confidential Ticket list its access grants ([#1267](https://github.com/vulnwatch/sentinel/issues/1267)) ([1ce08c1](https://github.com/vulnwatch/sentinel/commit/1ce08c1cdbd6f36d704358e39c46f20576690065))
* list the users who acted on a Ticket ([#1266](https://github.com/vulnwatch/sentinel/issues/1266)) ([8946182](https://github.com/vulnwatch/sentinel/commit/8946182aefd35352fdc915a5bf2b77c576bd6464))
* record the CNA of each CVE and expose it in the API ([#1263](https://github.com/vulnwatch/sentinel/issues/1263)) ([00471c9](https://github.com/vulnwatch/sentinel/commit/00471c9b3c27d14e3aa91d51dfb5d52bfa6b6353)), closes [#1250](https://github.com/vulnwatch/sentinel/issues/1250)
* record why a Ticket is ignored ([#1257](https://github.com/vulnwatch/sentinel/issues/1257)) ([c48bddd](https://github.com/vulnwatch/sentinel/commit/c48bdddba35bf011ce196cdbf69a6dc3dbaecb51))
* synchronize CNA names, types, and scopes from the CVE Program ([#1264](https://github.com/vulnwatch/sentinel/issues/1264)) ([f0a4a7a](https://github.com/vulnwatch/sentinel/commit/f0a4a7aeab7217643467fe0ea3813a2b23feca26)), closes [#1251](https://github.com/vulnwatch/sentinel/issues/1251)

## [0.20.0](https://github.com/vulnwatch/sentinel/compare/v0.19.0...v0.20.0) (2026-11-07)


### Features

* cover every automatic priority basis in the example dataset ([#1240](https://github.com/vulnwatch/sentinel/issues/1240)) ([0f882cf](https://github.com/vulnwatch/sentinel/commit/0f882cf1690365b77a513c665d4926890c213a0c))
* expose who set the priority override of a Ticket and when ([#1237](https://github.com/vulnwatch/sentinel/issues/1237)) ([8799d8b](https://github.com/vulnwatch/sentinel/commit/8799d8b608f0f770d603a8f44164ec4735cf61f0))

## [0.19.0](https://github.com/vulnwatch/sentinel/compare/v0.18.0...v0.19.0) (2026-11-07)


### ⚠ BREAKING CHANGES

* derive the Ticket deadlines from the Coordinated Release Date ([#1232](https://github.com/vulnwatch/sentinel/issues/1232))

### Features

* add expired and running embargoes to the example dataset ([#1234](https://github.com/vulnwatch/sentinel/issues/1234)) ([ccbf2d9](https://github.com/vulnwatch/sentinel/commit/ccbf2d9ce8f8340b0938ba72bfaa7ebc219b27a5))
* derive the Ticket deadlines from the Coordinated Release Date ([#1232](https://github.com/vulnwatch/sentinel/issues/1232)) ([126c0f9](https://github.com/vulnwatch/sentinel/commit/126c0f94c795d85a3b717e1cb867c8c8fc38f9c9))
* expose the basis of the automatic Ticket priority ([#1221](https://github.com/vulnwatch/sentinel/issues/1221)) ([1fd3e86](https://github.com/vulnwatch/sentinel/commit/1fd3e86869a77ce9890071814dd3bb872a81da11))
* filter and sort the Ticket list by embargo ([#1229](https://github.com/vulnwatch/sentinel/issues/1229)) ([1276962](https://github.com/vulnwatch/sentinel/commit/127696280301a5b101a9d4d8669ac3e06325c3b9))
* list the Tickets that duplicate a Ticket ([#1223](https://github.com/vulnwatch/sentinel/issues/1223)) ([c58fdb5](https://github.com/vulnwatch/sentinel/commit/c58fdb591fa1ecb705ea80f0542beff566224254))


### Bug Fixes

* **deps:** Update python:3.14-slim Docker digest to af8a5aa ([#1217](https://github.com/vulnwatch/sentinel/issues/1217)) ([9ccc3d6](https://github.com/vulnwatch/sentinel/commit/9ccc3d6ae796f07045bc1c51d55844262afb87ed))
* finalize a fetcher run when the soft time limit fires in an await ([#1224](https://github.com/vulnwatch/sentinel/issues/1224)) ([c6d3c2b](https://github.com/vulnwatch/sentinel/commit/c6d3c2b52f050e323e53883895d36f83983f226f))

## [0.18.0](https://github.com/vulnwatch/sentinel/compare/v0.17.0...v0.18.0) (2026-11-05)


### Features

* add a dataset Ticket with 12 packages and unify "unassigned" ([#1197](https://github.com/vulnwatch/sentinel/issues/1197)) ([3301c2a](https://github.com/vulnwatch/sentinel/commit/3301c2a10fc65cd12728c161ec24fd5c5f416b0e)), closes [#1196](https://github.com/vulnwatch/sentinel/issues/1196)
* log SQLAlchemy echo only at LOG_LEVEL=DEBUG ([#1210](https://github.com/vulnwatch/sentinel/issues/1210)) ([5317e39](https://github.com/vulnwatch/sentinel/commit/5317e39697190b30e3ee476adad59ea0493f5b82)), closes [#1200](https://github.com/vulnwatch/sentinel/issues/1200)
* reject a Ticket assignment when the assignee has changed ([#1214](https://github.com/vulnwatch/sentinel/issues/1214)) ([23be14b](https://github.com/vulnwatch/sentinel/commit/23be14b98a728eddc8a27e11c8cbf5c0284aabc6)), closes [#1205](https://github.com/vulnwatch/sentinel/issues/1205)


### Bug Fixes

* report the real next run in next_run_at of the fetcher list ([#1201](https://github.com/vulnwatch/sentinel/issues/1201)) ([9412004](https://github.com/vulnwatch/sentinel/commit/94120046284593cb4f67505736c91f3618846051))
* speed up Ticket list reads that evaluate the current phase ([#1213](https://github.com/vulnwatch/sentinel/issues/1213)) ([cbf39f9](https://github.com/vulnwatch/sentinel/commit/cbf39f9c3cb0caafb66818449c90b78512745452)), closes [#1211](https://github.com/vulnwatch/sentinel/issues/1211)

## [0.17.0](https://github.com/vulnwatch/sentinel/compare/v0.16.0...v0.17.0) (2026-11-04)


### ⚠ BREAKING CHANGES

* TICKET_ASSIGNEE_NOT_VA is removed; a bot target holding vulnerability_analyst is rejected with 400 TICKET_ASSIGNEE_NOT_ELIGIBLE; restricted analysts are assigned to non-confidential Tickets by every path; making a Ticket confidential, marking a bot account, and removing a role unassign ineligible assignees; the vulnerability_analyst role removed unassignment reasons are renamed.

### Features

* expose assignment eligibility and filter users by it ([#1194](https://github.com/vulnwatch/sentinel/issues/1194)) ([69fe3e6](https://github.com/vulnwatch/sentinel/commit/69fe3e61649ef3e00c391d3220d4028590e56151))
* let restricted analysts own Tickets and exclude bot assignees ([#1192](https://github.com/vulnwatch/sentinel/issues/1192)) ([5cf7cd2](https://github.com/vulnwatch/sentinel/commit/5cf7cd238eb18711f0a4c3bfb7222561824ffe87))
* let the assignee unassign themselves from a Ticket ([#1187](https://github.com/vulnwatch/sentinel/issues/1187)) ([7877205](https://github.com/vulnwatch/sentinel/commit/78772054ce866d28f7aa2ca856f1ad5975d12edc)), closes [#1185](https://github.com/vulnwatch/sentinel/issues/1185)

## [0.16.0](https://github.com/vulnwatch/sentinel/compare/v0.15.0...v0.16.0) (2026-11-03)


### Features

* sort Tickets by priority, then by their current due date ([#1182](https://github.com/vulnwatch/sentinel/issues/1182)) ([5a41e9d](https://github.com/vulnwatch/sentinel/commit/5a41e9d7bc47a0d6a31ed0eb57865d2fb9f571b4))


### Bug Fixes

* reconnect the capture helper on loss and update aio-pika ([#1172](https://github.com/vulnwatch/sentinel/issues/1172)) ([6275070](https://github.com/vulnwatch/sentinel/commit/6275070931e58bb4d853a682ea0e367b6c876391)), closes [#1171](https://github.com/vulnwatch/sentinel/issues/1171)

## [0.15.0](https://github.com/vulnwatch/sentinel/compare/v0.14.0...v0.15.0) (2026-11-01)


### ⚠ BREAKING CHANGES

* publish the API value sets and input constraints in OpenAPI ([#1165](https://github.com/vulnwatch/sentinel/issues/1165))

### Features

* filter the Ticket list by Product and track ([#1169](https://github.com/vulnwatch/sentinel/issues/1169)) ([7482e3e](https://github.com/vulnwatch/sentinel/commit/7482e3eb53c91c9f8a093da13720e2f71915e375))
* mark confidential Tickets in rows and name package maintainers ([#1167](https://github.com/vulnwatch/sentinel/issues/1167)) ([3cf9447](https://github.com/vulnwatch/sentinel/commit/3cf944756956a41b411c2ec319da421a7161d17e))
* publish the API value sets and input constraints in OpenAPI ([#1165](https://github.com/vulnwatch/sentinel/issues/1165)) ([97a14f7](https://github.com/vulnwatch/sentinel/commit/97a14f7ef812a9516f9e0f642c6b047985842cbc)), closes [#1160](https://github.com/vulnwatch/sentinel/issues/1160)

## [0.14.0](https://github.com/vulnwatch/sentinel/compare/v0.13.1...v0.14.0) (2026-10-29)


### Features

* expose the current phase of each Ticket ([#1154](https://github.com/vulnwatch/sentinel/issues/1154)) ([df6b615](https://github.com/vulnwatch/sentinel/commit/df6b615e2f5ee1f3d39029070de51823904ca956))
* return the running Sentinel version ([#1157](https://github.com/vulnwatch/sentinel/issues/1157)) ([f570dd9](https://github.com/vulnwatch/sentinel/commit/f570dd98d6e41ea02a6594bb81972955b3d578b6))
* return the signed-in user's capabilities ([#1150](https://github.com/vulnwatch/sentinel/issues/1150)) ([7e4fd54](https://github.com/vulnwatch/sentinel/commit/7e4fd5421f039101b9cfc8cdc16bd868c7cd30c8))

## [0.13.1](https://github.com/vulnwatch/sentinel/compare/v0.13.0...v0.13.1) (2026-10-29)


### Bug Fixes

* publish query parameters without null ([#1146](https://github.com/vulnwatch/sentinel/issues/1146)) ([8086696](https://github.com/vulnwatch/sentinel/commit/80866963f6bc1f0b4bd2f2f7114ca691fe16d6a6))

## [0.13.0](https://github.com/vulnwatch/sentinel/compare/v0.12.0...v0.13.0) (2026-10-28)


### ⚠ BREAKING CHANGES

* the actor of GET /api/v1/users/me/audit-log is no longer the string system, self, or admin; fetcher reads no longer return null actors to callers without manage_fetchers; roles[].assigned_by is no longer a bare UUID.
* separate the user directory from the admin user profile ([#1137](https://github.com/vulnwatch/sentinel/issues/1137))
* apply CVE accessibility to the global CVE source listing ([#1133](https://github.com/vulnwatch/sentinel/issues/1133))
* require authentication for every application read ([#1131](https://github.com/vulnwatch/sentinel/issues/1131))

### Features

* identify acting users to every reader of an action ([#1143](https://github.com/vulnwatch/sentinel/issues/1143)) ([8c9b34e](https://github.com/vulnwatch/sentinel/commit/8c9b34e1433db3e7a8e21ec8bba037081879059d))
* mark bot accounts in user representations ([#1141](https://github.com/vulnwatch/sentinel/issues/1141)) ([8d50e7d](https://github.com/vulnwatch/sentinel/commit/8d50e7d63ce4ecb5573087f0f8dc37131287816f)), closes [#1138](https://github.com/vulnwatch/sentinel/issues/1138)
* require authentication for every application read ([#1131](https://github.com/vulnwatch/sentinel/issues/1131)) ([3393c05](https://github.com/vulnwatch/sentinel/commit/3393c05ea33ab7da388f122c31d9ca0b9b40e23a)), closes [#1129](https://github.com/vulnwatch/sentinel/issues/1129)
* separate the user directory from the admin user profile ([#1137](https://github.com/vulnwatch/sentinel/issues/1137)) ([cfce2f7](https://github.com/vulnwatch/sentinel/commit/cfce2f7acf2c3afc9ca255941b103d1f0a8cf514))


### Bug Fixes

* apply CVE accessibility to the global CVE source listing ([#1133](https://github.com/vulnwatch/sentinel/issues/1133)) ([8a6ccb1](https://github.com/vulnwatch/sentinel/commit/8a6ccb1c0956ceeb01130d4ea2945480f8657a8d)), closes [#1128](https://github.com/vulnwatch/sentinel/issues/1128)
* publish omittable request members without null ([#1142](https://github.com/vulnwatch/sentinel/issues/1142)) ([cde9aca](https://github.com/vulnwatch/sentinel/commit/cde9aca5cc626d35c49584f4d7d3b594a2b7e99a))

## [0.12.0](https://github.com/vulnwatch/sentinel/compare/v0.11.0...v0.12.0) (2026-10-26)


### ⚠ BREAKING CHANGES

* **api:** answer trailing-slash paths with ROUTE_NOT_FOUND ([#1086](https://github.com/vulnwatch/sentinel/issues/1086))

### Bug Fixes

* **api:** answer trailing-slash paths with ROUTE_NOT_FOUND ([#1086](https://github.com/vulnwatch/sentinel/issues/1086)) ([25777c3](https://github.com/vulnwatch/sentinel/commit/25777c3ac7a23aa10737cf8ef3d3ea4884b941c4)), closes [#1075](https://github.com/vulnwatch/sentinel/issues/1075)
* start the API server without forwarded-header processing ([#1088](https://github.com/vulnwatch/sentinel/issues/1088)) ([a2a7492](https://github.com/vulnwatch/sentinel/commit/a2a74928ed044e61f69bb8732e8484db208e0fd4))

## [0.11.0](https://github.com/vulnwatch/sentinel/compare/v0.10.3...v0.11.0) (2026-10-23)


### ⚠ BREAKING CHANGES

* **api:** move the OpenAPI document and docs page under /api ([#1076](https://github.com/vulnwatch/sentinel/issues/1076))

### Features

* add the example-data load command for a fictional dataset ([#1080](https://github.com/vulnwatch/sentinel/issues/1080)) ([af3e98b](https://github.com/vulnwatch/sentinel/commit/af3e98b22bb516547d1abc128d191beb09b769fa)), closes [#1074](https://github.com/vulnwatch/sentinel/issues/1074)
* **api:** move the OpenAPI document and docs page under /api ([#1076](https://github.com/vulnwatch/sentinel/issues/1076)) ([2c283a9](https://github.com/vulnwatch/sentinel/commit/2c283a99e885b58578b82787836c40093a96d94e)), closes [#1073](https://github.com/vulnwatch/sentinel/issues/1073)


### Bug Fixes

* **api:** serve a pinned Swagger UI as the only interactive API docs ([#1071](https://github.com/vulnwatch/sentinel/issues/1071)) ([c86fb72](https://github.com/vulnwatch/sentinel/commit/c86fb7247422a8e5cae84e00889dbc12d2489d71)), closes [#1070](https://github.com/vulnwatch/sentinel/issues/1070)
* use a numeric image user and document Kubernetes deployments ([#1056](https://github.com/vulnwatch/sentinel/issues/1056)) ([4272cac](https://github.com/vulnwatch/sentinel/commit/4272caca18b37a06bbe94541f152ffc3186695fd)), closes [#1055](https://github.com/vulnwatch/sentinel/issues/1055)

## [0.10.3](https://github.com/vulnwatch/sentinel/compare/v0.10.2...v0.10.3) (2026-10-20)


### Bug Fixes

* point project URLs to the vulnwatch repository ([#1049](https://github.com/vulnwatch/sentinel/issues/1049)) ([15673c5](https://github.com/vulnwatch/sentinel/commit/15673c59c07c201388f0b3f9ebd58bea66ccb4f7))

## [0.10.2](https://github.com/StayPirate/sentinel/compare/v0.10.1...v0.10.2) (2026-10-20)


### Bug Fixes

* default CORS_ORIGINS to none and reject * and null origins ([#1040](https://github.com/StayPirate/sentinel/issues/1040)) ([d62c6a2](https://github.com/StayPirate/sentinel/commit/d62c6a26e607cbd96e463c8427f88cf2c8bdc887)), closes [#1037](https://github.com/StayPirate/sentinel/issues/1037)
* reject forged same-site requests and harden the session cookie ([#1044](https://github.com/StayPirate/sentinel/issues/1044)) ([0efe301](https://github.com/StayPirate/sentinel/commit/0efe301eec6b8517d22d15ff8ddf167ec3bd28fc))

## [0.10.1](https://github.com/StayPirate/sentinel/compare/v0.10.0...v0.10.1) (2026-10-19)


### Bug Fixes

* resolve the implementation roadmap closure audit findings ([#1020](https://github.com/StayPirate/sentinel/issues/1020)) ([eb5f636](https://github.com/StayPirate/sentinel/commit/eb5f63684db585feb6bacc6d89d63dfc27f00d9b)), closes [#1018](https://github.com/StayPirate/sentinel/issues/1018)

## [0.10.0](https://github.com/StayPirate/sentinel/compare/v0.9.0...v0.10.0) (2026-10-17)


### Features

* add IBS Product release detection ([#935](https://github.com/StayPirate/sentinel/issues/935)) ([4073d0b](https://github.com/StayPirate/sentinel/commit/4073d0beb01fc53b361883fed15b7b7a36771a5c)), closes [#923](https://github.com/StayPirate/sentinel/issues/923)
* add IBS request synchronization ([#967](https://github.com/StayPirate/sentinel/issues/967)) ([6cdf69a](https://github.com/StayPirate/sentinel/commit/6cdf69a58d75a1bde3d11b01357771b80bc175fc)), closes [#947](https://github.com/StayPirate/sentinel/issues/947)
* add IBS track release detection ([#937](https://github.com/StayPirate/sentinel/issues/937)) ([814e5e1](https://github.com/StayPirate/sentinel/commit/814e5e18317ef9131eef43088e8b508d5f8b77f1)), closes [#925](https://github.com/StayPirate/sentinel/issues/925)
* add set_track_delivery_status() and align the IBS action schema ([#964](https://github.com/StayPirate/sentinel/issues/964)) ([70ff8bd](https://github.com/StayPirate/sentinel/commit/70ff8bdc3794e4d2dc26bbf068a688cf91be3d4b)), closes [#946](https://github.com/StayPirate/sentinel/issues/946)
* add the IBS client with source info and source diff ([#936](https://github.com/StayPirate/sentinel/issues/936)) ([9a16af9](https://github.com/StayPirate/sentinel/commit/9a16af9844375c306b808c29fbb7cb62e469a05c))
* add the IBS consumer heartbeat and status endpoint ([#985](https://github.com/StayPirate/sentinel/issues/985)) ([d8eb25c](https://github.com/StayPirate/sentinel/commit/d8eb25c1492f40c8f47496e3b23d53f0e1092060))
* add the IBS Product repository download boundary ([#933](https://github.com/StayPirate/sentinel/issues/933)) ([18ce97c](https://github.com/StayPirate/sentinel/commit/18ce97cae0156d644e661d1775381e81ea90e238))
* add the IBS RabbitMQ consumer with package-commit acceleration ([#982](https://github.com/StayPirate/sentinel/issues/982)) ([12d7c97](https://github.com/StayPirate/sentinel/commit/12d7c976a5a7d95cf2c434e99b7e07d8de85d8ae))
* add the IBS RabbitMQ request wake-ups ([#1001](https://github.com/StayPirate/sentinel/issues/1001)) ([e1a8753](https://github.com/StayPirate/sentinel/commit/e1a875338c02e34a8bdf4ab6d155640c3037f1d4))
* add the IBS request search, detail, diff, and history operations ([#962](https://github.com/StayPirate/sentinel/issues/962)) ([019852c](https://github.com/StayPirate/sentinel/commit/019852cf6938b622be9fb3cf7c26c90160cac4f4)), closes [#945](https://github.com/StayPirate/sentinel/issues/945)
* add the IBS submission and release request lists ([#961](https://github.com/StayPirate/sentinel/issues/961)) ([f8feb1f](https://github.com/StayPirate/sentinel/commit/f8feb1f692f473c15a070cc8bdcb89541f57321c))
* add the shared IBS request reconciliation ([#965](https://github.com/StayPirate/sentinel/issues/965)) ([eca7c11](https://github.com/StayPirate/sentinel/commit/eca7c11526f94e5ab0d523d838f50d6641f7d598))


### Bug Fixes

* apply request_delay in the IBS release detectors ([#950](https://github.com/StayPirate/sentinel/issues/950)) ([709acab](https://github.com/StayPirate/sentinel/commit/709acab94245979891eccccad66ddf7c1c9583d0))
* bound affected-version expansion in CVE record ingestion ([#997](https://github.com/StayPirate/sentinel/issues/997)) ([c21177b](https://github.com/StayPirate/sentinel/commit/c21177b71874f2322ea019eb5ceba14084a1b4af)), closes [#993](https://github.com/StayPirate/sentinel/issues/993)
* bound decoding and media-type parsing of external HTTP responses ([#999](https://github.com/StayPirate/sentinel/issues/999)) ([7334a5c](https://github.com/StayPirate/sentinel/commit/7334a5c8ad3bc9c42168fd2ac63a8cb169aa3d18)), closes [#994](https://github.com/StayPirate/sentinel/issues/994)
* consolidate the fetcher request-delay contract ([#957](https://github.com/StayPirate/sentinel/issues/957)) ([7a74be4](https://github.com/StayPirate/sentinel/commit/7a74be448ad360781e51ab6e2b4b9a4acea3a4a0))
* **deps:** refresh lock file for dnspython and opentelemetry fixes ([d8b95f3](https://github.com/StayPirate/sentinel/commit/d8b95f37de32e2bae81d3885f3b8c63c6365b3b1))
* document the actual error responses in the OpenAPI contract ([#992](https://github.com/StayPirate/sentinel/issues/992)) ([fdd2c23](https://github.com/StayPirate/sentinel/commit/fdd2c236b2665f72a113eda8c79fe6a2ceafa9ac))
* handle JSON beyond the parser's limits consistently ([#988](https://github.com/StayPirate/sentinel/issues/988)) ([dc1e179](https://github.com/StayPirate/sentinel/commit/dc1e179311987051638cbc3d74d8cb8ede887c64)), closes [#986](https://github.com/StayPirate/sentinel/issues/986)
* make the request-input admissibility check linear in body size ([#996](https://github.com/StayPirate/sentinel/issues/996)) ([5849992](https://github.com/StayPirate/sentinel/commit/5849992f2ce7df08582e9bdcecc0d66a2a5e6a20))
* make the shared HTTP client honor the proxy environment variables ([#1000](https://github.com/StayPirate/sentinel/issues/1000)) ([1a3ff25](https://github.com/StayPirate/sentinel/commit/1a3ff2536599d2d3cee5541c9e051d5ec2452b85)), closes [#998](https://github.com/StayPirate/sentinel/issues/998)
* return 422, not 500, for out-of-range dates and deep settings ([#1003](https://github.com/StayPirate/sentinel/issues/1003)) ([3cca5b1](https://github.com/StayPirate/sentinel/commit/3cca5b1209da688a18da397f31ad63d6b797c3b1)), closes [#995](https://github.com/StayPirate/sentinel/issues/995)
* return framework-generated API errors in the standard envelope ([#991](https://github.com/StayPirate/sentinel/issues/991)) ([9a60e46](https://github.com/StayPirate/sentinel/commit/9a60e463ed4a77afea101fb72c38846337896046))
* terminate git's process group when interrupted during start ([#927](https://github.com/StayPirate/sentinel/issues/927)) ([9940351](https://github.com/StayPirate/sentinel/commit/9940351e4a3b90bde540a259231644262951ba65)), closes [#926](https://github.com/StayPirate/sentinel/issues/926)

## [0.9.0](https://github.com/StayPirate/sentinel/compare/v0.8.0...v0.9.0) (2026-10-11)


### Features

* add BaseGitFetcher and the GIT_CLONE_BASE_DIR setting ([#887](https://github.com/StayPirate/sentinel/issues/887)) ([52a05c7](https://github.com/StayPirate/sentinel/commit/52a05c7d8474395ca65a68424ddf130c4a8e229a))
* add the CISA KEV catalog fetcher ([#861](https://github.com/StayPirate/sentinel/issues/861)) ([13829f6](https://github.com/StayPirate/sentinel/commit/13829f6dd16115cb47f69815368863b04367d2b0)), closes [#849](https://github.com/StayPirate/sentinel/issues/849)
* add the CVE affected-versions read endpoint ([#867](https://github.com/StayPirate/sentinel/issues/867)) ([30e55b0](https://github.com/StayPirate/sentinel/commit/30e55b0d8fc306e425a2c9113094d63e0a3a099f)), closes [#864](https://github.com/StayPirate/sentinel/issues/864)
* add the CVE record parser ([#883](https://github.com/StayPirate/sentinel/issues/883)) ([e814f13](https://github.com/StayPirate/sentinel/commit/e814f131802d667ee40be085d499537d09a1cf9d))
* add the CVE source failure retry evaluator ([#904](https://github.com/StayPirate/sentinel/issues/904)) ([4ca7b54](https://github.com/StayPirate/sentinel/commit/4ca7b5462d1a9924ad44d42e683e67b448cc66e6))
* add the EPSS score fetcher ([#855](https://github.com/StayPirate/sentinel/issues/855)) ([c842aa1](https://github.com/StayPirate/sentinel/commit/c842aa13540a4bdd45833cd06c21bae7f165a83b)), closes [#848](https://github.com/StayPirate/sentinel/issues/848)
* add the Git operations utility ([#885](https://github.com/StayPirate/sentinel/issues/885)) ([879fc7b](https://github.com/StayPirate/sentinel/commit/879fc7b85e193eb1fee6bd0b1b88bde89974319b)), closes [#877](https://github.com/StayPirate/sentinel/issues/877)
* add the GitHub Security Advisories fetcher ([#869](https://github.com/StayPirate/sentinel/issues/869)) ([f9d54d1](https://github.com/StayPirate/sentinel/commit/f9d54d1f1824cb212e286650bb71e7dbb22b1b74))
* add the Linux Kernel CVE fetcher and the git-worker runtime ([#890](https://github.com/StayPirate/sentinel/issues/890)) ([57c5209](https://github.com/StayPirate/sentinel/commit/57c5209f4452a6b2850586e7220ab92c05ecd5b6)), closes [#880](https://github.com/StayPirate/sentinel/issues/880)
* add the Linux Kernel CVE record mapping ([#889](https://github.com/StayPirate/sentinel/issues/889)) ([aebeb70](https://github.com/StayPirate/sentinel/commit/aebeb70486dd536b590ceb937aff20b2eb9fa9ee)), closes [#879](https://github.com/StayPirate/sentinel/issues/879)
* add the MITRE CVE fetcher ([#897](https://github.com/StayPirate/sentinel/issues/897)) ([24705e1](https://github.com/StayPirate/sentinel/commit/24705e19c322c9adb8ca4925a7d6a5e69b302805)), closes [#882](https://github.com/StayPirate/sentinel/issues/882)
* add the MITRE CVE record mapping ([#896](https://github.com/StayPirate/sentinel/issues/896)) ([f1c7e6f](https://github.com/StayPirate/sentinel/commit/f1c7e6f78d4757a5989f3cec1fe8e89def7e229f)), closes [#881](https://github.com/StayPirate/sentinel/issues/881)
* add the NVD CVE fetcher ([#911](https://github.com/StayPirate/sentinel/issues/911)) ([beba746](https://github.com/StayPirate/sentinel/commit/beba74642b7f5c5df41f0fdc021f317076995345))
* add the NVD CVE record mapping ([#908](https://github.com/StayPirate/sentinel/issues/908)) ([acab48a](https://github.com/StayPirate/sentinel/commit/acab48a808c68fcfd5be0d6ace7c21295a39225c))
* add the OSV advisory fetcher ([#863](https://github.com/StayPirate/sentinel/issues/863)) ([327b413](https://github.com/StayPirate/sentinel/commit/327b4138c1b0719518bef9ed1fa4bc783e193989)), closes [#850](https://github.com/StayPirate/sentinel/issues/850)
* add the Red Hat CVE fetcher and its production-registry isolation ([#852](https://github.com/StayPirate/sentinel/issues/852)) ([0bdc493](https://github.com/StayPirate/sentinel/commit/0bdc4939eb41cffcb418330009d7e21b4f557a87))
* reduce external CVSS vectors to their Base metrics ([#873](https://github.com/StayPirate/sentinel/issues/873)) ([e5d70e3](https://github.com/StayPirate/sentinel/commit/e5d70e3b338fca81eff32994f63a61321fe0f74c)), closes [#868](https://github.com/StayPirate/sentinel/issues/868)
* share the NVD Source API cache across on-demand fetches ([#913](https://github.com/StayPirate/sentinel/issues/913)) ([f809288](https://github.com/StayPirate/sentinel/commit/f80928895eee45bddd8994068e8c8bf31e6c92d4))


### Bug Fixes

* derive KEV "missing" from the run start, not its finish ([#862](https://github.com/StayPirate/sentinel/issues/862)) ([57973fd](https://github.com/StayPirate/sentinel/commit/57973fd6b08e51a449fc6c59e7f763734b38bae4)), closes [#860](https://github.com/StayPirate/sentinel/issues/860)
* initialize redbeat config before generating entry keys ([#858](https://github.com/StayPirate/sentinel/issues/858)) ([a7d1a0a](https://github.com/StayPirate/sentinel/commit/a7d1a0a84f6c310c1afdcf86b065df1c290f2472)), closes [#854](https://github.com/StayPirate/sentinel/issues/854)
* reject secret header values that are not valid at startup ([#914](https://github.com/StayPirate/sentinel/issues/914)) ([86e574e](https://github.com/StayPirate/sentinel/commit/86e574ec381535bc4b95f8cf425b1efd1431eafa)), closes [#910](https://github.com/StayPirate/sentinel/issues/910)
* reject surrogate code points in external and request strings ([#916](https://github.com/StayPirate/sentinel/issues/916)) ([414a895](https://github.com/StayPirate/sentinel/commit/414a8958c9eaaa9fbaca6e1a9dd7bbe0d5c442fa))

## [0.8.0](https://github.com/StayPirate/sentinel/compare/v0.7.0...v0.8.0) (2026-10-06)


### Features

* add deactivation impact preview and manage-user deactivate ([#828](https://github.com/StayPirate/sentinel/issues/828)) ([4aed0d5](https://github.com/StayPirate/sentinel/commit/4aed0d5ef033d1dfa70a3815873464020abb2c58))
* add log redaction processor for secrets and credential URIs ([#839](https://github.com/StayPirate/sentinel/issues/839)) ([6fe691f](https://github.com/StayPirate/sentinel/commit/6fe691f0126998f4c5d5dc8029f7af01ad05f8d5)), closes [#802](https://github.com/StayPirate/sentinel/issues/802)
* add manual role management and final-VA-loss unassignment ([#812](https://github.com/StayPirate/sentinel/issues/812)) ([258fc35](https://github.com/StayPirate/sentinel/commit/258fc355c2769c0aae07f601e65a98b90fbd3875))
* add the all-CVE default-version CVSS recalculation runner ([#842](https://github.com/StayPirate/sentinel/issues/842)) ([72c6042](https://github.com/StayPirate/sentinel/commit/72c60428f76088911462a33018a8fa19b3ac1b78))
* add the CVSS recalculation lease operations and execution fence ([#841](https://github.com/StayPirate/sentinel/issues/841)) ([654a23f](https://github.com/StayPirate/sentinel/commit/654a23f92d46986c27b41a37d0250465389f9896))
* add the default CVSS version setting mutation and PATCH endpoint ([#844](https://github.com/StayPirate/sentinel/issues/844)) ([9ea11a1](https://github.com/StayPirate/sentinel/commit/9ea11a1401b50c5b7f60ca6715f3dba127b05978))
* add the default-CVSS impact preview and its endpoint ([#840](https://github.com/StayPirate/sentinel/issues/840)) ([40b947a](https://github.com/StayPirate/sentinel/commit/40b947acd2df72020662816be28c3323f456683f))
* add the manage-user update command ([#816](https://github.com/StayPirate/sentinel/issues/816)) ([cd1d2b9](https://github.com/StayPirate/sentinel/commit/cd1d2b945993f8603f439b5fa2b63cdd92b3ab1f))
* add the manual CVSS recalculation admission and its endpoint ([#843](https://github.com/StayPirate/sentinel/issues/843)) ([e7391c3](https://github.com/StayPirate/sentinel/commit/e7391c3207f0407ce0a764537d5859116328818c))
* add user deactivation and the deactivate endpoint ([#822](https://github.com/StayPirate/sentinel/issues/822)) ([bbfb050](https://github.com/StayPirate/sentinel/commit/bbfb050d401c6d4a356919174a05eba51dac7ab8))


### Bug Fixes

* resolve CLI users by username only and bound CLI input ([#818](https://github.com/StayPirate/sentinel/issues/818)) ([dbfa2e6](https://github.com/StayPirate/sentinel/commit/dbfa2e64f07dbebee8b06d16f14c4e46905f31df))

## [0.7.0](https://github.com/StayPirate/sentinel/compare/v0.6.0...v0.7.0) (2026-10-04)


### Features

* add AIMAAS threshold sync and Product eligibility recalculation ([#770](https://github.com/StayPirate/sentinel/issues/770)) ([5b1222d](https://github.com/StayPirate/sentinel/commit/5b1222d6d0ac4ba36255d7acfac558724d50c735))
* add automatic Ticket reference ingestion ([#754](https://github.com/StayPirate/sentinel/issues/754)) ([477a0b7](https://github.com/StayPirate/sentinel/commit/477a0b7b4bc3d31b581b5b76760f92576ed2dc77))
* add CVE fetcher per-CVE finalization and the default CVE catch-up ([#801](https://github.com/StayPirate/sentinel/issues/801)) ([1a9329f](https://github.com/StayPirate/sentinel/commit/1a9329f7088f8ca5d7f2e849fa4d6ca7527ffcfa))
* add CVE fetcher registry, source status, and catch-up task ([#760](https://github.com/StayPirate/sentinel/issues/760)) ([342a232](https://github.com/StayPirate/sentinel/commit/342a232e86ab52e76c44f42626e2a17e8f9aae10))
* add CVE list, CVE detail, and CVE source listing endpoints ([#752](https://github.com/StayPirate/sentinel/issues/752)) ([6272db6](https://github.com/StayPirate/sentinel/commit/6272db68d86643f990958db3de545a18acb57af8))
* add CVE refetch endpoint and create/associate freshness refresh ([#804](https://github.com/StayPirate/sentinel/issues/804)) ([e88f462](https://github.com/StayPirate/sentinel/commit/e88f462e3820cc3caec3050635c2620fb23720b5))
* add on-demand CVE fetch publication and the fetch_single_cve task ([#803](https://github.com/StayPirate/sentinel/issues/803)) ([f3b8f5c](https://github.com/StayPirate/sentinel/commit/f3b8f5cf08d0ecf3cb7dd52eb5edc471a5fa9703))
* add post-ingest CVE package resolution ([#796](https://github.com/StayPirate/sentinel/issues/796)) ([97419b6](https://github.com/StayPirate/sentinel/commit/97419b66a8fb4b8ad9a085f7acd2e7f9f64740d3))
* add source-neutral CVE upsert with Ticket composition ([#759](https://github.com/StayPirate/sentinel/issues/759)) ([3c2b79c](https://github.com/StayPirate/sentinel/commit/3c2b79c5589724e185f76ca9ebeb5b46100edf16))
* add the AIMAAS Product lifecycle synchronization fetcher ([#769](https://github.com/StayPirate/sentinel/issues/769)) ([c457503](https://github.com/StayPirate/sentinel/commit/c457503d5d8c3fde61ee81489f0901c7e7ac3283))
* add the lifecycle transition evaluator and reconciliation ([#771](https://github.com/StayPirate/sentinel/issues/771)) ([01f91c4](https://github.com/StayPirate/sentinel/commit/01f91c4727e9494e8afb77ee1dfa8a9913ba1d9b))
* add the maintainer workbench queries and endpoints ([#776](https://github.com/StayPirate/sentinel/issues/776)) ([c9ee9e4](https://github.com/StayPirate/sentinel/commit/c9ee9e4409243e554784d45921f10e1c5a163082))
* add the package addition endpoint and Product catalog backfill ([#795](https://github.com/StayPirate/sentinel/issues/795)) ([03e9a10](https://github.com/StayPirate/sentinel/commit/03e9a106391003dd1829702d81447c7c6c542d8e))
* add the package addition orchestration ([#792](https://github.com/StayPirate/sentinel/issues/792)) ([5889754](https://github.com/StayPirate/sentinel/commit/5889754db1887a2662395c8205324587afc6f2e5))
* add the package-record creation boundary ([#777](https://github.com/StayPirate/sentinel/issues/777)) ([142e1cd](https://github.com/StayPirate/sentinel/commit/142e1cde3ac5402fda2e4801dce1a42ee75b6951)), closes [#774](https://github.com/StayPirate/sentinel/issues/774)
* add the Product catalog list query and endpoint ([#767](https://github.com/StayPirate/sentinel/issues/767)) ([5f2abd7](https://github.com/StayPirate/sentinel/commit/5f2abd768d3d2c1fa5db42ff40228cbdf9942959))
* add the SMELT maintained-package client ([#788](https://github.com/StayPirate/sentinel/issues/788)) ([b007667](https://github.com/StayPirate/sentinel/commit/b00766701c6571c52d358f6ce6e52b408da60e61))
* add the SMELT package maintainership client ([#778](https://github.com/StayPirate/sentinel/issues/778)) ([d637811](https://github.com/StayPirate/sentinel/commit/d637811176ec6f39094b0cb75b83c72bfe647417))
* add the SMELT Product catalog synchronization fetcher ([#768](https://github.com/StayPirate/sentinel/issues/768)) ([7ad3069](https://github.com/StayPirate/sentinel/commit/7ad30695d113d2dfffca92e9d71452307f3c3890))
* add Ticket convergence publication, drains, and operator rerun ([#794](https://github.com/StayPirate/sentinel/issues/794)) ([6c5fcd4](https://github.com/StayPirate/sentinel/commit/6c5fcd4ae02b81e5d77b99d167dcf198c5a59112))
* add trusted-external CVSS batch and CVE-rejection boundary ([#756](https://github.com/StayPirate/sentinel/issues/756)) ([288d446](https://github.com/StayPirate/sentinel/commit/288d4464928cc5c6d31ac61b0dac1dc83f8ed8e7)), closes [#749](https://github.com/StayPirate/sentinel/issues/749)


### Bug Fixes

* reject NUL characters in consumer-supplied API input ([#791](https://github.com/StayPirate/sentinel/issues/791)) ([c6869c7](https://github.com/StayPirate/sentinel/commit/c6869c7f036695e3b62c5c54c47c0f49a53b18b4))
* reject NUL characters in persisted external strings ([#790](https://github.com/StayPirate/sentinel/issues/790)) ([2c1696b](https://github.com/StayPirate/sentinel/commit/2c1696b4bc58280e0022f557fa9d909596764004))

## [0.6.0](https://github.com/StayPirate/sentinel/compare/v0.5.1...v0.6.0) (2026-10-01)


### Features

* add automatic priority refresh and manual severity endpoint ([#674](https://github.com/StayPirate/sentinel/issues/674)) ([24091e7](https://github.com/StayPirate/sentinel/commit/24091e71a67c13157586ebc795f120d0417c7f99)), closes [#666](https://github.com/StayPirate/sentinel/issues/666)
* add CPE-to-package mapping loader and resolvers ([#610](https://github.com/StayPirate/sentinel/issues/610)) ([4022f30](https://github.com/StayPirate/sentinel/commit/4022f302bf5a73d1eaa969176093debedf49a2a3))
* add cross-Ticket package search endpoint ([#735](https://github.com/StayPirate/sentinel/issues/735)) ([ad23d39](https://github.com/StayPirate/sentinel/commit/ad23d39adb75f9b9fba76613ccc73d499b2e2637))
* add CVE association and its endpoint ([#696](https://github.com/StayPirate/sentinel/issues/696)) ([1b98d04](https://github.com/StayPirate/sentinel/commit/1b98d042c318fcaf53bf543297d0ac62e8d25628)), closes [#689](https://github.com/StayPirate/sentinel/issues/689)
* add CVE enrichment child tables and CVE child indexes ([#625](https://github.com/StayPirate/sentinel/issues/625)) ([c6574be](https://github.com/StayPirate/sentinel/commit/c6574be84f6636e8451daf25438df856559f01e7))
* add CVE path resolution and the CVSS assessments read ([#681](https://github.com/StayPirate/sentinel/issues/681)) ([eda8854](https://github.com/StayPirate/sentinel/commit/eda88546a44ef3ae62ce62f84ae4b2c206b3aa6c)), closes [#668](https://github.com/StayPirate/sentinel/issues/668)
* add CVE root, source, CVSS assessment, and identifier tables ([#620](https://github.com/StayPirate/sentinel/issues/620)) ([2bd7508](https://github.com/StayPirate/sentinel/commit/2bd7508c6303e064ca14537ddf7ec746dd92a80e)), closes [#613](https://github.com/StayPirate/sentinel/issues/613)
* add derived actionability and the Ticket package-tree read ([#655](https://github.com/StayPirate/sentinel/issues/655)) ([b78b3a9](https://github.com/StayPirate/sentinel/commit/b78b3a9c3a44cc2eaffb9391fc7091313167624a))
* add explicit Ticket assignment and the priority override ([#701](https://github.com/StayPirate/sentinel/issues/701)) ([dcc716c](https://github.com/StayPirate/sentinel/commit/dcc716c22651fafc4ac6d6c47efe2a0e09003200))
* add FK access-path indexing criterion and ticket assignee index ([#626](https://github.com/StayPirate/sentinel/issues/626)) ([c6ccef5](https://github.com/StayPirate/sentinel/commit/c6ccef57f9af983e3350538abdb262c23601fd2d))
* add IBS request and request action persistence ([#644](https://github.com/StayPirate/sentinel/issues/644)) ([0f96d0b](https://github.com/StayPirate/sentinel/commit/0f96d0b2a4227d45020fc731be99430a6c9ab02e)), closes [#638](https://github.com/StayPirate/sentinel/issues/638)
* add IBS track release checkpoint and action track persistence ([#645](https://github.com/StayPirate/sentinel/issues/645)) ([96ac841](https://github.com/StayPirate/sentinel/commit/96ac841f958ce655cbb55e8e4a3189913caa82ed))
* add identifier syntax and pure ticket priority and deadline rules ([#608](https://github.com/StayPirate/sentinel/issues/608)) ([43b8919](https://github.com/StayPirate/sentinel/commit/43b8919fbfb4b381b60fb109062e48e552d43d0d))
* add manual Ticket references and reference read endpoints ([#739](https://github.com/StayPirate/sentinel/issues/739)) ([d678e1d](https://github.com/StayPirate/sentinel/commit/d678e1d0cd152feeacc51d127f3f5b9015012d43))
* add manual-zone exits (reopen and revert-duplicate) and endpoints ([#705](https://github.com/StayPirate/sentinel/issues/705)) ([4e54475](https://github.com/StayPirate/sentinel/commit/4e544750655d4cfdcda290aff63336682e55a336))
* add package exclusion and restoration endpoints ([#731](https://github.com/StayPirate/sentinel/issues/731)) ([32f9533](https://github.com/StayPirate/sentinel/commit/32f953354dd8da41bb3ec388d6a4136aef8f3324))
* add Product catalog tables and lifecycle SQL expression ([#641](https://github.com/StayPirate/sentinel/issues/641)) ([0bcc039](https://github.com/StayPirate/sentinel/commit/0bcc0392ff112cb1b9e7b705fd9bdaed18a25fb5)), closes [#635](https://github.com/StayPirate/sentinel/issues/635)
* add Product eligibility override endpoint ([#728](https://github.com/StayPirate/sentinel/issues/728)) ([4e5a848](https://github.com/StayPirate/sentinel/commit/4e5a8482961df12b23533f114c1545558f5afde9)), closes [#723](https://github.com/StayPirate/sentinel/issues/723)
* add pure CVSS vector parsing and score resolution ([#606](https://github.com/StayPirate/sentinel/issues/606)) ([1bdf1e0](https://github.com/StayPirate/sentinel/commit/1bdf1e0e16e4cf4cb16f37ba54ae9fed770fa876)), closes [#602](https://github.com/StayPirate/sentinel/issues/602)
* add pure product lifecycle and eligibility evaluators ([#609](https://github.com/StayPirate/sentinel/issues/609)) ([555ae7e](https://github.com/StayPirate/sentinel/commit/555ae7e0890acaedef6759f6771d2ba81e5b95b3))
* add the CVSS chain recalculation in both modes ([#678](https://github.com/StayPirate/sentinel/issues/678)) ([3ffc564](https://github.com/StayPirate/sentinel/commit/3ffc56436d7a8ed16eb65e87ee8db029e37d56dd))
* add the manual SUSE CVSS deletion and its endpoint ([#686](https://github.com/StayPirate/sentinel/issues/686)) ([a7fc207](https://github.com/StayPirate/sentinel/commit/a7fc207a093243250ceef55b81d4a35bfd794c57))
* add the manual SUSE CVSS upsert and its endpoint ([#685](https://github.com/StayPirate/sentinel/issues/685)) ([c31cde3](https://github.com/StayPirate/sentinel/commit/c31cde353d22d33d331cf0f7c096f2b24a58d27c)), closes [#669](https://github.com/StayPirate/sentinel/issues/669)
* add the Ticket detail read ([#656](https://github.com/StayPirate/sentinel/issues/656)) ([ef710ef](https://github.com/StayPirate/sentinel/commit/ef710ef103dd33567db2f5e9f015810a2b594962)), closes [#650](https://github.com/StayPirate/sentinel/issues/650)
* add the Ticket list read ([#660](https://github.com/StayPirate/sentinel/issues/660)) ([90b8a75](https://github.com/StayPirate/sentinel/commit/90b8a75b915ae0909defd12f7c2cc2cfc1420eb8)), closes [#652](https://github.com/StayPirate/sentinel/issues/652)
* add the Ticket mutation primitives ([#671](https://github.com/StayPirate/sentinel/issues/671)) ([81d0402](https://github.com/StayPirate/sentinel/commit/81d0402256c58c921e352c3541fb47787319d07a))
* add Ticket access grant endpoints ([#720](https://github.com/StayPirate/sentinel/issues/720)) ([d40865a](https://github.com/StayPirate/sentinel/commit/d40865af529671a0ffe9366b059234f2dce19b82))
* add Ticket audit event, access grant, and reference tables ([#623](https://github.com/StayPirate/sentinel/issues/623)) ([5d793a4](https://github.com/StayPirate/sentinel/commit/5d793a479e65b9ecd1de001bb941ce4222e9ba43)), closes [#615](https://github.com/StayPirate/sentinel/issues/615)
* add Ticket audit trail service with typed event validation ([#653](https://github.com/StayPirate/sentinel/issues/653)) ([4f3b156](https://github.com/StayPirate/sentinel/commit/4f3b15691cac33e5f0007bfc02e5ffb2ae28a803)), closes [#647](https://github.com/StayPirate/sentinel/issues/647)
* add Ticket confidentiality and Coordinated Release Date endpoints ([#715](https://github.com/StayPirate/sentinel/issues/715)) ([1b019a3](https://github.com/StayPirate/sentinel/commit/1b019a323a95ebc1ba45f4116f248cfec7db120d))
* add Ticket core table ([#621](https://github.com/StayPirate/sentinel/issues/621)) ([bc4be0e](https://github.com/StayPirate/sentinel/commit/bc4be0e20be3408459ebd5cb1558c24c30b8961b)), closes [#614](https://github.com/StayPirate/sentinel/issues/614)
* add Ticket creation with placeholder CVE and its endpoint ([#695](https://github.com/StayPirate/sentinel/issues/695)) ([e7efb6d](https://github.com/StayPirate/sentinel/commit/e7efb6dda0ef1a0d9fe81e9792e36d61b69ffee2)), closes [#688](https://github.com/StayPirate/sentinel/issues/688)
* add Ticket due-date and track milestone SQL expressions ([#657](https://github.com/StayPirate/sentinel/issues/657)) ([4f2f00b](https://github.com/StayPirate/sentinel/commit/4f2f00b622257542914b026b885b896440fd98fd)), closes [#651](https://github.com/StayPirate/sentinel/issues/651)
* add Ticket ignore and mark-as-duplicate with their endpoints ([#702](https://github.com/StayPirate/sentinel/issues/702)) ([d1cc3f1](https://github.com/StayPirate/sentinel/commit/d1cc3f10ba41ad4e49c74a6e17691f70586ad749))
* add Ticket package and track persistence ([#642](https://github.com/StayPirate/sentinel/issues/642)) ([4a9d8d8](https://github.com/StayPirate/sentinel/commit/4a9d8d8b0f7e48bb14827ea0d4696fce4921a815))
* add Ticket package Product occurrence and maintainer persistence ([#643](https://github.com/StayPirate/sentinel/issues/643)) ([9123fc5](https://github.com/StayPirate/sentinel/commit/9123fc5b6c1708991fe7af34abf59ecd1e3b1238))
* add Ticket visibility, SNTL resolution, and audit-log API ([#654](https://github.com/StayPirate/sentinel/issues/654)) ([072beae](https://github.com/StayPirate/sentinel/commit/072beae18a363051910e094649a1fc48a5d19818))
* add track affectedness change endpoint ([#727](https://github.com/StayPirate/sentinel/issues/727)) ([8749178](https://github.com/StayPirate/sentinel/commit/874917808633a1aebf540bdd8661db7354c212ff)), closes [#722](https://github.com/StayPirate/sentinel/issues/722)
* **cli:** require help text on all CLI parameters ([#718](https://github.com/StayPirate/sentinel/issues/718)) ([25ca3e1](https://github.com/StayPirate/sentinel/commit/25ca3e1045234ae1b6af35c4e85c725e7190a037)), closes [#716](https://github.com/StayPirate/sentinel/issues/716)


### Bug Fixes

* **api:** reject coerced scalar types in JSON request bodies ([#719](https://github.com/StayPirate/sentinel/issues/719)) ([2e585f0](https://github.com/StayPirate/sentinel/commit/2e585f08435f8dff8aa08fa043d3f5d424605cfe)), closes [#714](https://github.com/StayPirate/sentinel/issues/714)
* bump PyJWT to &gt;=2.14.0 to resolve CVE-2026-102274 ([#707](https://github.com/StayPirate/sentinel/issues/707)) ([7a136fd](https://github.com/StayPirate/sentinel/commit/7a136fd7a5058d74801e80a8d635c8ad447a9de1))
* lock the CVE root with FOR NO KEY UPDATE to avoid FK deadlocks ([#704](https://github.com/StayPirate/sentinel/issues/704)) ([d5ef08f](https://github.com/StayPirate/sentinel/commit/d5ef08f1a635593be0876d071f6730eb470d2253))

## [0.5.1](https://github.com/StayPirate/sentinel/compare/v0.5.0...v0.5.1) (2026-09-23)


### Bug Fixes

* align fetcher terminal outcome accounting ([#583](https://github.com/StayPirate/sentinel/issues/583)) ([db81836](https://github.com/StayPirate/sentinel/commit/db81836c240b526adf353ea1642bc7f28e5af38a))
* reject login sessions for superseded passwords ([#587](https://github.com/StayPirate/sentinel/issues/587)) ([62e7850](https://github.com/StayPirate/sentinel/commit/62e7850bd8e10aa3fd64d5eac57d590fb2c54f5a))
* return result contracts from existing User mutations ([#584](https://github.com/StayPirate/sentinel/issues/584)) ([ab4e7f6](https://github.com/StayPirate/sentinel/commit/ab4e7f670304946bfe5aa46bcafe1a397cb05da6))
* serialize session creation with User state ([#585](https://github.com/StayPirate/sentinel/issues/585)) ([0fb2829](https://github.com/StayPirate/sentinel/commit/0fb282992367b89ea493634ceb3bc5a1bfeb0114))
* validate IBS download base URL ([#582](https://github.com/StayPirate/sentinel/issues/582)) ([f65b698](https://github.com/StayPirate/sentinel/commit/f65b698c712e771026d8750e363390f6aa890a51))

## [0.5.0](https://github.com/StayPirate/sentinel/compare/v0.4.0...v0.5.0) (2026-08-24)


### Features

* add admin fetcher config and audit-log reads ([#306](https://github.com/StayPirate/sentinel/issues/306)) ([5e498c5](https://github.com/StayPirate/sentinel/commit/5e498c571159703229f34ae6252f3fca7814b5bc))
* add fetcher configuration mutation ([#307](https://github.com/StayPirate/sentinel/issues/307)) ([74bff8c](https://github.com/StayPirate/sentinel/commit/74bff8c58ab094043b88c505e48bb38431c4e825))
* add fetcher diagnostic CLI commands ([#324](https://github.com/StayPirate/sentinel/issues/324)) ([952cb31](https://github.com/StayPirate/sentinel/commit/952cb3106c758aa26e6bf136b37b7fba61c03a99)), closes [#236](https://github.com/StayPirate/sentinel/issues/236)
* add fetcher persistence and audit foundation ([#257](https://github.com/StayPirate/sentinel/issues/257)) ([cf6ac43](https://github.com/StayPirate/sentinel/commit/cf6ac432f41341e125299bcd5c0da49c3aece6cb))
* add generic run_fetcher task with atomic run acquisition ([#261](https://github.com/StayPirate/sentinel/issues/261)) ([19469ee](https://github.com/StayPirate/sentinel/commit/19469eeb7e63d3e830bb325ea2c842ccfbf3bf84)), closes [#242](https://github.com/StayPirate/sentinel/issues/242)
* add manual fetcher trigger ([#321](https://github.com/StayPirate/sentinel/issues/321)) ([4c17ab4](https://github.com/StayPirate/sentinel/commit/4c17ab4d1507f3d1ed91ef47d59e1774a5e226f8)), closes [#244](https://github.com/StayPirate/sentinel/issues/244)
* add public fetcher observation API ([#303](https://github.com/StayPirate/sentinel/issues/303)) ([9826cf5](https://github.com/StayPirate/sentinel/commit/9826cf55049060babf29e8e5995a3154653b6473))
* add queued state to fetcher run lifecycle ([#311](https://github.com/StayPirate/sentinel/issues/311)) ([f0e5e15](https://github.com/StayPirate/sentinel/commit/f0e5e1537edde5ce894045dbe66fe4771b54c93a))
* bootstrap fetcher configs during process startup ([#265](https://github.com/StayPirate/sentinel/issues/265)) ([6a0f2ef](https://github.com/StayPirate/sentinel/commit/6a0f2ef5051cc1f963418b22e7231de8af73e38d))
* implement BaseFetcher lifecycle and registry ([#260](https://github.com/StayPirate/sentinel/issues/260)) ([1684986](https://github.com/StayPirate/sentinel/commit/168498617ae7a055c254ec0104f9a3adad803341))
* reconcile RedBeat schedule against FetcherConfig at Beat startup ([#300](https://github.com/StayPirate/sentinel/issues/300)) ([17b0394](https://github.com/StayPirate/sentinel/commit/17b039456c316c265c6a6ce16891e9b133afee7d))


### Bug Fixes

* allow Renovate custom manager to scan backend/tests/conftest.py ([#285](https://github.com/StayPirate/sentinel/issues/285)) ([529c939](https://github.com/StayPirate/sentinel/commit/529c9396b44e70a19e0faa10bee7c0fd382a3154)), closes [#284](https://github.com/StayPirate/sentinel/issues/284)
* clarify per-delivery fetcher timeout semantics ([#319](https://github.com/StayPirate/sentinel/issues/319)) ([ca1a17e](https://github.com/StayPirate/sentinel/commit/ca1a17ef791c5b2f02717be6d6ef4564eb7bae64)), closes [#314](https://github.com/StayPirate/sentinel/issues/314)
* configure explicit socket timeouts for RedBeat's Redis client ([#305](https://github.com/StayPirate/sentinel/issues/305)) ([70ba15b](https://github.com/StayPirate/sentinel/commit/70ba15b58a84b94876594b8f33476e43c306bf35)), closes [#304](https://github.com/StayPirate/sentinel/issues/304)
* dispose async engine across Celery event-loop boundaries ([#296](https://github.com/StayPirate/sentinel/issues/296)) ([ac9cfbe](https://github.com/StayPirate/sentinel/commit/ac9cfbe80cbfa336924d9f8817599b25a784d0e3)), closes [#293](https://github.com/StayPirate/sentinel/issues/293)
* finalize fetcher runs after setup failures ([#312](https://github.com/StayPirate/sentinel/issues/312)) ([6220fb2](https://github.com/StayPirate/sentinel/commit/6220fb27f4b55c978df710583a59c32defad1bca))
* persist per-run Celery hard time limit for stale detection ([#315](https://github.com/StayPirate/sentinel/issues/315)) ([ab507af](https://github.com/StayPirate/sentinel/commit/ab507afbb89e66efef57b67f5484d892373842a7)), closes [#310](https://github.com/StayPirate/sentinel/issues/310)
* require prefork Celery worker pool with startup validation ([#318](https://github.com/StayPirate/sentinel/issues/318)) ([6651ca9](https://github.com/StayPirate/sentinel/commit/6651ca9187bcdd45a1b1220548a7c293461d910b)), closes [#313](https://github.com/StayPirate/sentinel/issues/313)


### Documentation

* fix contradictions in fetcher-infrastructure run() lifecycle ([#299](https://github.com/StayPirate/sentinel/issues/299)) ([64f25c8](https://github.com/StayPirate/sentinel/commit/64f25c89d07a797a52c6b1d6b195422844695832))

## [0.4.0](https://github.com/StayPirate/sentinel/compare/v0.3.0...v0.4.0) (2026-08-14)


### Features

* add identity audit persistence and service ([#155](https://github.com/StayPirate/sentinel/issues/155)) ([794c985](https://github.com/StayPirate/sentinel/commit/794c98502470fb99e53de0bd43d6091289ec852a))
* add Session and ApiKey persistence models ([#151](https://github.com/StayPirate/sentinel/issues/151)) ([eb4af4d](https://github.com/StayPirate/sentinel/commit/eb4af4dd228b1a0770aae3b9059a3fcb03bcc81a))
* **auth:** add JWT session service, logout, and cleanup task ([#158](https://github.com/StayPirate/sentinel/issues/158)) ([482c1d4](https://github.com/StayPirate/sentinel/commit/482c1d42d0603b1a1bc0e3c36bd1fb6bca3adaa6))
* **auth:** add local password login endpoint with lockout ([#162](https://github.com/StayPirate/sentinel/issues/162)) ([18c5534](https://github.com/StayPirate/sentinel/commit/18c55340140efb17f4a7b7b218298cfc2103078b)), closes [#114](https://github.com/StayPirate/sentinel/issues/114)
* **auth:** add optional authentication for public reads ([#229](https://github.com/StayPirate/sentinel/issues/229)) ([807668d](https://github.com/StayPirate/sentinel/commit/807668d17cfadf326a451f994da942c4d4407ca3))
* **auth:** add unified authentication dependencies ([#178](https://github.com/StayPirate/sentinel/issues/178)) ([a0ad9d8](https://github.com/StayPirate/sentinel/commit/a0ad9d81ac0dc449d355077898644f317f08e647))
* constrain api_key.key_hash to SHA-256 hex digest format ([#154](https://github.com/StayPirate/sentinel/issues/154)) ([3890175](https://github.com/StayPirate/sentinel/commit/3890175587cef115bc218ecb837684466de5e91c)), closes [#150](https://github.com/StayPirate/sentinel/issues/150)
* **identity:** add API key lifecycle service with audit trail ([#174](https://github.com/StayPirate/sentinel/issues/174)) ([42d53a9](https://github.com/StayPirate/sentinel/commit/42d53a916933453fbefcd41d601c30a73145e00d))
* **identity:** add API key management endpoints ([#181](https://github.com/StayPirate/sentinel/issues/181)) ([8d65fb0](https://github.com/StayPirate/sentinel/commit/8d65fb069495aab43cc46c89f59d496b13c34aa9))
* **identity:** add CLI infrastructure and user bootstrap commands ([#201](https://github.com/StayPirate/sentinel/issues/201)) ([5035e62](https://github.com/StayPirate/sentinel/commit/5035e624e42ccfe5bca96977c494b01363ef4261))
* **identity:** add password reset and unlock services ([#184](https://github.com/StayPirate/sentinel/issues/184)) ([a2c256c](https://github.com/StayPirate/sentinel/commit/a2c256c0d6ab3828345e5fc5564565d219ed8a16))
* **identity:** add remaining local identity CLI commands ([#202](https://github.com/StayPirate/sentinel/issues/202)) ([5085cf7](https://github.com/StayPirate/sentinel/commit/5085cf7e1dc82400663335da1e25a799b71bc6fb))
* **identity:** add ticket-independent admin user mutation APIs ([#198](https://github.com/StayPirate/sentinel/issues/198)) ([c656808](https://github.com/StayPirate/sentinel/commit/c65680879de71a2a6f21ece01c980bc1bcc4c597))
* **identity:** add user lifecycle create/update/reactivate services ([#183](https://github.com/StayPirate/sentinel/issues/183)) ([f5e256e](https://github.com/StayPirate/sentinel/commit/f5e256e9a19a61978ac8973e9369fc8f718b51cf))
* **identity:** add user read, profile, and identity audit APIs ([#195](https://github.com/StayPirate/sentinel/issues/195)) ([7ff84be](https://github.com/StayPirate/sentinel/commit/7ff84be0d0709d5728e3e3d3315262c7313b407b)), closes [#123](https://github.com/StayPirate/sentinel/issues/123)
* **platform:** add system settings persistence and bootstrap ([#204](https://github.com/StayPirate/sentinel/issues/204)) ([a3b960b](https://github.com/StayPirate/sentinel/commit/a3b960b0169c955a2e322a72dd921efa9d336b1c)), closes [#113](https://github.com/StayPirate/sentinel/issues/113)
* **platform:** add system settings read and audit log APIs ([#222](https://github.com/StayPirate/sentinel/issues/222)) ([80ba9d6](https://github.com/StayPirate/sentinel/commit/80ba9d6c1af639b893b090cb5e834afd0d40a3ec)), closes [#120](https://github.com/StayPirate/sentinel/issues/120)


### Bug Fixes

* align User.roles and manager_id cascade with unsupported deletion ([#153](https://github.com/StayPirate/sentinel/issues/153)) ([d58f76c](https://github.com/StayPirate/sentinel/commit/d58f76c9b5d88be8de6c5a2127c06fac80b5521d)), closes [#149](https://github.com/StayPirate/sentinel/issues/149)
* run API transaction commit before response is sent ([#165](https://github.com/StayPirate/sentinel/issues/165)) ([f376a26](https://github.com/StayPirate/sentinel/commit/f376a26373129308a50033078ef7bd8d73428301))
* trace greenlet and thread execution in coverage measurement ([#167](https://github.com/StayPirate/sentinel/issues/167)) ([ea29110](https://github.com/StayPirate/sentinel/commit/ea29110de36355c09c17daaca7ca98001c6defe0)), closes [#166](https://github.com/StayPirate/sentinel/issues/166)

## [0.3.0](https://github.com/StayPirate/sentinel/compare/v0.2.0...v0.3.0) (2026-08-03)


### Features

* add AuditEventMixin and BaseAuditLog audit trail infrastructure ([#83](https://github.com/StayPirate/sentinel/issues/83)) ([8338a71](https://github.com/StayPirate/sentinel/commit/8338a71c2b239db49ee5b5f5ba19df6c7b6751c1))
* add Celery application bootstrap with startup validation ([#80](https://github.com/StayPirate/sentinel/issues/80)) ([6db7ca5](https://github.com/StayPirate/sentinel/commit/6db7ca5e35a0b8dbec6087ed86c04253c6ccf4f1))
* add health/readiness endpoints and image assertions ([#91](https://github.com/StayPirate/sentinel/issues/91)) ([0773f95](https://github.com/StayPirate/sentinel/commit/0773f95702cde6763452987d075b5f066fdce508))
* add identity root models and static RBAC resolution ([#54](https://github.com/StayPirate/sentinel/issues/54)) ([373223b](https://github.com/StayPirate/sentinel/commit/373223b91f310198719798dcb8a24b2584dd3727))
* add shared HTTP client and TLS trust store infrastructure ([#79](https://github.com/StayPirate/sentinel/issues/79)) ([5849f98](https://github.com/StayPirate/sentinel/commit/5849f983a28c8a30f37486150c0aff06f68e3f72))
* add structured logging and request correlation ([#45](https://github.com/StayPirate/sentinel/issues/45)) ([63318c2](https://github.com/StayPirate/sentinel/commit/63318c2a974fe9abd1f5ca8b8386a2d3fbababfd))


### Bug Fixes

* eliminate release-please uv.lock race condition via extra-files ([#82](https://github.com/StayPirate/sentinel/issues/82)) ([e91b77f](https://github.com/StayPirate/sentinel/commit/e91b77f7436c9ac98213e39265220031e240c47a)), closes [#81](https://github.com/StayPirate/sentinel/issues/81)


### Documentation

* define async model factory fixture pattern ([#51](https://github.com/StayPirate/sentinel/issues/51)) ([a64a480](https://github.com/StayPirate/sentinel/commit/a64a4804ea2726eee3f7fecbbff053ada17e5099))

## [0.2.0](https://github.com/StayPirate/Sentinel/compare/v0.1.0...v0.2.0) (2026-07-30)


### Features

* add versioning strategy and release-please automation ([882c89a](https://github.com/StayPirate/Sentinel/commit/882c89ac3050273f8a5faf4cd99052a25116c5bb))
* apply testing infrastructure rollout ([c608447](https://github.com/StayPirate/Sentinel/commit/c608447821ea2fa438ff8d48840690727387a26c))
* converge Python version to 3.13 with single source of truth ([77a6aee](https://github.com/StayPirate/Sentinel/commit/77a6aee4355f992faa2d45a4122f8dc83c53edd9))
* type secret configuration fields as SecretStr ([8fd58ce](https://github.com/StayPirate/Sentinel/commit/8fd58cec6432325c0643d009ffb86167646670ed))


### Bug Fixes

* replace python-jose with PyJWT to resolve ecdsa vulnerability ([e230d23](https://github.com/StayPirate/Sentinel/commit/e230d23ef0f8b3c4fdc13e71b846a3a3379e1025))
* resolve test deprecation warning and improve dev setup ([#12](https://github.com/StayPirate/Sentinel/issues/12)) ([fa1cf0c](https://github.com/StayPirate/Sentinel/commit/fa1cf0cfd77926f4eef9256e16a8fb54684afa96))
* target sentinel-smoke project in image compose_exec fixture ([1967942](https://github.com/StayPirate/Sentinel/commit/19679425d58da8fa47d62147b412d1ca1caf09d6))


### Documentation

* add health-endpoints spec, resolve NET-DES-01 ([4b69939](https://github.com/StayPirate/Sentinel/commit/4b69939a677f11c43aa98142b63f2c5d7c33204b))
* apply CVE affected data gaps action plan (OP-1 through OP-6) ([81b86ec](https://github.com/StayPirate/Sentinel/commit/81b86ec03a5a7d17615f9751758da61c06f719f8))
* drop image-testing-setup draft, decouple smoke-test spec ([248532f](https://github.com/StayPirate/Sentinel/commit/248532fb9cc0425431be154729423f8aa162ec3b))
* resolve all 5 configuration review findings ([b817f0b](https://github.com/StayPirate/Sentinel/commit/b817f0b240af35e81ab87c122fb85d78ece14259))
* rewrite architecture.md, move operational content to deployment.md ([52b3f9b](https://github.com/StayPirate/Sentinel/commit/52b3f9baee7b2cecceee9ef635acfc0ee2925b33))
