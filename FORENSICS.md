# Review past iPhone connections in TC2

## Which app contacted a domain?

1. On the iPhone, open **Settings → Privacy & Security → App Privacy Report**. If it was enabled, use Share to save the report privately to your Mac. Preserve the original. [Apple describes the seven-day window](https://support.apple.com/en-us/102188). Collection begins when enabled. Turning it off clears the report.
2. Open **Security Home → TC2 → Guided forensics → Past app connections**. Select **Add files** and choose the exported .ndjson file. Use one export at a time to avoid counting overlapping records twice.
3. Select **Start → Explore timeline**. Search for a domain or app identifier. Select a row to inspect the source and timestamps. Check the underlying record before reporting a finding.
4. Read first and last contact as the bounds of an aggregate record. The reported hits do not give a separate timestamp for every contact. Embedded web content can account for a domain. A contact alone cannot identify what was sent or establish user intent. See [Apple’s field definitions](https://developer.apple.com/documentation/network/inspecting-app-activity-data).

## What if the incident is older?

* Preserve existing backups before making another. For an encrypted local backup use **Guided forensics → Decrypt and analyze**. Protect the password, decrypted working copy and reports. See [MVT backup analysis](https://docs.mvt.re/en/latest/ios/backup/check/).
* For existing MVT results use **Past app connections → Add MVT folder**. App byte counters can indicate usage without identifying destinations. A link in a message establishes neither a visit nor a connection.
* If you already have saved network logs, inspect their coverage and device identifiers. A DNS lookup alone does not prove a connection. Similar timestamps are insufficient to assign a domain to an app.

## Preserve the evidence

Keep the originals and record the acquisition time, device, time zone and date range. Compare SHA-256 hashes when making copies. A matching hash verifies byte equality with the hashed input. It cannot establish that the original was complete. Keep all reports in private storage.

TC2 normalizes supported epoch and offset-aware timestamps to UTC for comparison. Check the original field and source reference for each event. Treat missing times as unknown. Exact domain terms in local STIX indicators are leads for review. An empty result may reflect missing coverage or unsupported data.
