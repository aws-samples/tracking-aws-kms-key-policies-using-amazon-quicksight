from helper.logger import logger
from helper.aws_kms_client import KMSClient
from typing import Dict, List
from datetime import datetime


class KMSGrantsExtractor:
    def __init__(self, account_id: str, region: str):
        self.account_id = account_id
        self.region = region
        self.kms_client = KMSClient(account_id, region)

    def extract_grants_data(self, key_map: Dict) -> List[Dict]:
        """
        Extract grants data from KMS keys.
        
        Args:
            key_map: Dictionary containing KMS keys data
            
        Returns:
            List of grant records
        """
        grants_data = []
        
        for key_data in key_map.get("kms_keys", []):
            key_id = key_data["KeyId"]
            
            for grant in key_data.get("Grants", []):
                grant_record = {
                    "Date": datetime.now().strftime("%Y-%m-%d"),
                    "KeyId": key_id,
                    "GrantId": grant.get("GrantId"),
                    "Name": grant.get("Name"),
                    "CreationDate": grant.get("CreationDate").strftime("%Y-%m-%dT%H:%M:%S%z") if grant.get("CreationDate") else None,
                    "GranteePrincipal": grant.get("GranteePrincipal"),
                    "IssuingAccount": grant.get("IssuingAccount"),
                    "Operations": grant.get("Operations", [])
                }
                grants_data.append(grant_record)
        
        logger.info(f"Extracted {len(grants_data)} grants records")
        return grants_data