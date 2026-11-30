"""
AWS Lambda function that:
1. Collects KMS key metadata, policies and grants
2. Records each key's last usage via the native KMS GetKeyLastUsage API
"""

from helper.logger import logger
from datetime import datetime

from helper.aws_s3_client import S3Client
from helper.aws_kms_client import KMSClient
from helper.aws_key_policy_extractor import KMSPolicyExtractor
from helper.aws_kms_grants_extractor import KMSGrantsExtractor


def handler(event, context):

    logger.info(f"Processing event: {event}")

    account_number = event.get("accountId")
    account_region = event.get("region")
    # Friendly account name resolved by the list-accounts step; falls back to
    # the account number when name resolution is disabled/unavailable.
    account_name = event.get("accountName") or account_number
    funcStatus = event

    s3_client = S3Client()

    try:
        # Collect the full KMS key inventory. Each key object now also carries
        # its last-usage information sourced from the KMS GetKeyLastUsage API.
        kms_client = KMSClient(account_number, account_region)
        keys = kms_client.get_key_inventory()

        today = datetime.now().strftime("%Y/%m/%d")

        # Part 1: Persist per-key 'last used' data (from GetKeyLastUsage).
        store_last_used_data(s3_client, keys, today)

        # Part 2: Process KMS key metadata and key policies.
        kms_policy_extractor = KMSPolicyExtractor(account_number, account_region, account_name)
        keys_with_policies = kms_policy_extractor.split_key_policies(key_map=keys)

        s3_client.upload_data(
            data=keys_with_policies,
            file_path=f"kms/key_data/{today}/",
            file_name=f"kms_insight_data_{account_number}{account_region}.gz"
        )

        # Part 3: Process and store KMS grants data.
        kms_grants_extractor = KMSGrantsExtractor(account_number, account_region)
        grants_data = kms_grants_extractor.extract_grants_data(key_map=keys)

        s3_client.upload_data(
            data=grants_data,
            file_path=f"kms/grants_data/{today}/",
            file_name=f"kms_grants_data_{account_number}{account_region}.gz"
        )

    except Exception as e:
        logger.error(f"Failed processing KMS data: {str(e)}")
        raise

    funcStatus['funcState'] = "complete"
    return funcStatus


def store_last_used_data(s3_client, keys, date_path):
    """
    Build and persist per-key 'last used' records from the KMS GetKeyLastUsage
    data attached to each key during inventory collection.

    Only keys that have been used since KMS began tracking get a record. Keys
    with no recorded usage are intentionally omitted so they continue to surface
    in the 'KMS Keys with no Last Used Event Time' dashboard view (via the LEFT
    JOIN producing a null event time).

    Args:
        s3_client: S3Client used to upload the gzipped JSON records
        keys: Dictionary returned by KMSClient.get_key_inventory()
        date_path: Collection date path in YYYY/MM/DD format
    """
    for key in keys.get("kms_keys", []):
        last_used_date = key.get("LastUsedDate")
        # Only keys with a recorded last-usage timestamp get a last_used record.
        # Keys that have never been used, or that we cannot read, are classified
        # via the key's LastUsedStatus field on the main key data (Used / Not Used
        # / No Access), so the dashboard can still account for them.
        if not last_used_date:
            continue

        key_id = key.get("KeyId")
        record = {
            "keyID": key_id,
            "EventTime": last_used_date,
            "EventName": key.get("LastUsedOperation"),
            "cloudtraileventid": key.get("LastUsedCloudTrailEventId"),
            "kmsrequestid": key.get("LastUsedKmsRequestId"),
        }

        # folder for historical record
        s3_client.upload_data(
            data=[record],
            file_path=f"kms/key_last_used/{date_path}/last_used/",
            file_name=f"kms_last_used_data_{key_id}.gz"
        )

        # folder for 'latest' state (read by the dashboard's Glue table)
        s3_client.upload_data(
            data=[record],
            file_path="kms/key_last_used/latest/",
            file_name=f"kms_last_used_data_{key_id}.gz"
        )

# For local testing
if __name__ == "__main__":
    logger.info("<<<<<<<<<< KMSReadLambda >>>>>>>>>>")
    test_event = {
        "accountId": "123456789012",
        "region": "eu-west-2"
    }
    handler(test_event, None)