# SSH-Based Backdoor

Since 2022, the Savage Ladybug, also known as FIN7, deploys a Windows spesific SSH-based backdoor by packaging a self-contained OpenSSH toolset and an installer named install.bat. This capability provides attackers with persistent, stealth remote access and reliable file exfiltration using an outbound reverse SSH tunnel and SFTP.

The full report is available [here](https://catalyst.prodaft.com/public/report/ssh-based-backdoor).

# Indicators of Compromise (IOC)

## C2 Servers
```
193.233.205.55
207.90.237.140
166.88.159.175
5.181.159.118
166.88.159.181
206.206.127.254
38.114.100.203
194.59.183.100
166.88.159.162
```

## Delivery Server
```
194.87.39.183
```

## File Hashes

| SHA256                                                           | File                               |
| :--------------------------------------------------------------- |----------------------------------- |
| 6125dd568bad941f51594004a00da31d4a2120ce86ad54b18916c335df2e97db | Backdoor Installation ZIP          |
| 47c8dd805d24d3cabe6fab5ed775fe24d4d8a3b62fdbb60895b8fc40263a44d5 | Backdoor Installation ZIP          |
| a29bdd1745b827d672f1de43f3105bd3841d673cc27cc8737944eb1d1750db2b | Backdoor Installation ZIP          |
| 849e8f1223341487bdcd95ceb0036093b632a9b9b6e09840ec2aa68d409ee74e | Backdoor Installation Batch Script |
| eac15b0fe13853bb0677b2d34a7dd219818b77a910d1ce50df4930fb6bd1c7bd | Backdoor Installation Batch Script |
| 6622beb811233e561a0181260cf50b997dd6ff524c1cd0db35d8b86d922467e6 | Archived SSH Backdoor Configs      |
| 4345f7bb97b4c48a25e408735739a92fadd64ecfdc8a7761f0a497ed4b23b1b0 | Archived SSH Backdoor Configs      |
