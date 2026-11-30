import boto3
import logging
import re

from config import Config
from botocore.exceptions import ClientError

# Configure logging
logger = logging.getLogger()
log_level = Config.LOG_LEVEL
logger.setLevel(getattr(logging, log_level))


def get_active_accounts():
    """
    Retrieves active accounts (id + name) from AWS Organizations.

    Uses pagination to handle large numbers of accounts. The account name comes
    directly from ListAccounts (no extra API calls needed).
    """
    try:
        session = boto3.session.Session()
        client = session.client('organizations')
        paginator = client.get_paginator('list_accounts')

        active_accounts = []

        # Paginate through accounts and fetch active ones
        for page in paginator.paginate():
            for account in page['Accounts']:
                if account['Status'] == 'ACTIVE':
                    active_accounts.append({
                        "id": account['Id'],
                        "name": account.get('Name', account['Id'])
                    })

        logger.info(f"Retrieved {len(active_accounts)} active accounts.")
        return active_accounts
    except ClientError as e:
        logger.error(f"AWS client error retrieving active accounts: {e}")
    except Exception as e:
        logger.error(f"Unexpected error retrieving active accounts: {e}")

    return []


def get_account_name(org_client, account_id):
    """
    Resolve a single account's friendly name from AWS Organizations.

    Falls back to the account id if the name cannot be resolved (e.g. no
    Organizations access for a 'local'/'list' deployment).
    """
    try:
        account = org_client.describe_account(AccountId=account_id)['Account']
        return account.get('Name', account_id)
    except Exception as e:
        logger.warning(f"Could not resolve name for account {account_id}: {e}")
        return account_id


def handler(event, context):
    """
    Lambda function handler that processes the event and retrieves active accounts
    and regions.

    Returns a combination of each active account (id + name) and region. When
    RESOLVE_ACCOUNT_NAMES is 'y', accountName is the friendly AWS Organizations
    name; otherwise it defaults to the account id (previous behaviour).
    """

    sts = boto3.client('sts')
    resolve_names = Config.RESOLVE_ACCOUNT_NAMES.strip().lower() == "y"

    try:
        # Get environment variables with a fallback default
        default_region = boto3.session.Session().region_name

        # Use REGIONS_TO_SCAN if it's not empty, otherwise use DEFAULT_REGIONS
        regions_to_use = Config.REGIONS_TO_SCAN or default_region
        regions = regions_to_use.split(",")

        logger.info(f"Regions configured: {regions}")
        logger.info(f"Resolve account names: {resolve_names}")

        # Fetch active accounts as a list of {"id": ..., "name": ...}
        account_entries = []
        deployment_type = Config.DEPLOYMENT_TYPE
        if deployment_type == "org":
            logger.info("Deployment type is 'org'. Retrieving active accounts.")
            account_entries = get_active_accounts()
            if not account_entries:
                logger.error("No accounts found in AWS Organization.")
            if not resolve_names:
                for entry in account_entries:
                    entry["name"] = entry["id"]
        elif deployment_type == "local":
            logger.info("Deployment type is 'local'. Using the current account only.")
            account_id = sts.get_caller_identity()['Account']
            name = get_account_name(boto3.client('organizations'), account_id) if resolve_names else account_id
            account_entries = [{"id": account_id, "name": name}]
        else:
            logger.info("Deployment type is 'account list'.")
            accounts = [acc.strip() for acc in deployment_type.split(",")]
            invalid_accounts = [acc for acc in accounts if not re.match(r'^\d{12}$', acc)]
            if invalid_accounts:
                logger.error(f"Invalid account(s) {invalid_accounts} in input detected. Please check the provided AWS account list!")
            else:
                logger.info("Deployment type is 'list'. Processing the provided active accounts.")
                org_client = boto3.client('organizations') if resolve_names else None
                for acc in accounts:
                    name = get_account_name(org_client, acc) if resolve_names else acc
                    account_entries.append({"id": acc, "name": name})

        # Create combinations of accounts (id + name) and regions
        output = [
            {"accountId": entry["id"], "accountName": entry["name"], "region": region}
            for entry in account_entries
            for region in regions
        ]

        logger.info(f"Processing of {len(output)} account-region combinations.")
        return output
    except Exception as e:
        logger.error(f"Error in lambda handler: {e}")
        raise
