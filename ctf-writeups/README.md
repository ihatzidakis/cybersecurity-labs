# Log Analysis: Detecting an FTP Brute-Force Attack in IIS Logs

*Completed as part of a team project (CMIT 424, UMGC).*

## Objective
Analyze a provided IIS FTP log to determine how many failed logins occurred, identify the source and origin of the attacker, and check whether any login succeeded.

## Tools Used
PowerShell (Get-FileHash, Select-String, Measure-Object, Group-Object), ipinfo.io

## Methodology
1. **Verified file integrity.** Computed MD5 and SHA1 hashes of the log with `Get-FileHash` and confirmed they matched the provided values.
2. **Reviewed the log structure.** Extracted the header with `Select-String` and found the fields: time, client IP, method, URI stem, status, and Win32 status.
3. **Counted failed logins.** Searched for FTP status 530 and counted matches with `Measure-Object`.
4. **Identified the source.** Extracted IP addresses from the 530 entries and grouped and counted them to see which addresses were responsible.
5. **Counted successful logins.** Repeated the search for status 230.
6. **Compared the two lists.** Used a script to check whether any IP in the failed-login list also appeared in the successful-login list.
7. **Geolocated the IP.** Queried ipinfo.io with `Invoke-RestMethod`.

## Findings
- **159,908** failed login attempts (FTP status 530), all from a single IP: `211.100.100.200`.
- **2** successful logins (FTP status 230).
- The same IP appears in both the failed and successful login lists, which suggests the attacker gained access (event order was not verified).
- The IP geolocates to Beijing, China (AS4847, China Networks Inter-Exchange). Geolocation shows where an IP is registered, not who the actor is.
- The log format has no username field, so the targeted account could not be determined from this data.

## Takeaways
- A very high number of failed logins from one IP, along with a success from the same IP, is a classic brute-force pattern (the order of events should be confirmed with timestamps).
- **Detection:** alert on a high rate of 530 responses from one source, and correlate with a later 230 from the same source.
- **Prevention:** account lockout, IP rate limiting or blocking, and moving from FTP to SFTP/FTPS, since FTP sends credentials unencrypted.
- **Limitations:** my searches matched the status codes anywhere in a line rather than only in the status field, and the overlap check shows the IP in both lists but not the order of events. With more time I'd parse the `sc-status` field directly and compare timestamps.
- MITRE ATT&CK: T1110 (Brute Force).

### Screenshots

**Step 1: Hash verification**

<img width="1808" height="508" alt="step1-hash-verification" src="https://github.com/user-attachments/assets/b9372e29-e390-4133-9429-9d726e20b1c5" />

**Step 2: Log header fields**

<img width="1776" height="156" alt="step2-log-header-fields-clean" src="https://github.com/user-attachments/assets/f933f66c-8093-4cfd-b227-cfe71d9eedec" />

**Step 3: Failed login count**

<img width="1878" height="308" alt="step3-failed-login-count-clean" src="https://github.com/user-attachments/assets/ea0cc18d-cfc6-45eb-a2d6-e6358c3593cb" />

**Step 4: Failed logins grouped by IP**

<img width="2012" height="332" alt="step4-failed-logins-by-ip-clean" src="https://github.com/user-attachments/assets/8bf6aeed-abe5-4d39-937e-dbc9016edb64" />

**Step 5: Successful logins**

<img width="1388" height="102" alt="step5-successful-logins-clean" src="https://github.com/user-attachments/assets/4ee81744-a54c-45bc-a780-0a32384922f1" />

**Step 6: Overlap check**

<img width="1638" height="218" alt="step6-overlap-check-clean" src="https://github.com/user-attachments/assets/38dac335-4664-4c1d-9e5f-66fd9675629f" />

**Step 7: IP geolocation**

<img width="1608" height="426" alt="step7-ip-geolocation-clean" src="https://github.com/user-attachments/assets/490b63aa-21fd-4f82-8d3d-49ae86c2ed42" />

