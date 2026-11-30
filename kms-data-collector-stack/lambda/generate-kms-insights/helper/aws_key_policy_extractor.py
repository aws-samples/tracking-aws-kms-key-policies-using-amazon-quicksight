from datetime import datetime
from typing import List, Dict, Any
from helper.logger import logger


def canonical(value: Any) -> Any:
    """
    Return a value with dict keys and list members in a deterministic order.

    AWS does not guarantee the ordering of a principal list or of the keys inside
    a condition block, so the same unchanged key policy serialises differently
    from one collection run to the next. Because this solution stores a daily
    snapshot, that turns a stable policy into a stream of phantom changes: across
    13 months of snapshots the condition column recorded over 24,000 apparent
    changes and principalservice over 2,000, against roughly 140 real policy
    edits in the same period. It also splits one logical principal set across
    several distinct strings, so grouping and filtering on it under-counts.

    Ordering carries no meaning in either structure -- a condition block is a
    mapping, and a principal list is a set of alternatives -- so imposing an
    order loses nothing and makes day-to-day comparison possible.

    Lists are sorted by their string form so that mixed scalar types (condition
    values can be strings, numbers or booleans) cannot raise a TypeError.

    Note that Action is deliberately NOT normalised here: it was measured as
    already stable across the full history, and reordering it would create a
    one-off phantom change on every key for no benefit.
    """
    if isinstance(value, dict):
        return {key: canonical(value[key]) for key in sorted(value)}
    if isinstance(value, list):
        return sorted((canonical(item) for item in value), key=str)
    return value


class KMSPolicyExtractor:
    def __init__(self, account_number: str, region: str, account_name: str = None):
        """
        Initialize KMS Policy Extractor.
        
        Args:
            region: AWS region
            account_number: AWS account number
            account_name: Friendly AWS Organizations account name (falls back to
                the account number when not resolved)
        """
        self.region = region
        self.account_number = account_number
        self.account_name = account_name or account_number

    def split_key_policies(self, key_map: Dict) -> List[Dict]:
        """
        Split KMS key policies for detailed reporting.

        Args:
            key_map: Dictionary containing KMS keys and their policies

        Returns:
            List of dictionaries containing detailed policy information
        """
        try:
            kms_keys_with_policies = []
            logger.info(f"{len(key_map['kms_keys'])} KMS keys found in [{self.region}]")

            for key in key_map["kms_keys"]:
                if "Policies" not in key:
                    continue

                # A key whose policy denied GetKeyPolicy has no statement to
                # split, but it still exists and must be counted. Emit one
                # synthetic row for it: the Athena view CROSS JOIN UNNESTs
                # action, so a row with no action entry produces no row at all
                # and the key vanishes from the dataset with no trace.
                if key.get("ReadStatus") == "Listed only" and not key["Policies"]:
                    kms_keys_with_policies.extend(
                        self._process_policy_statements(key, [{"Action": [""]}])
                    )
                    continue

                # Process each policy
                for policy in key["Policies"]:
                    if "Statement" not in policy:
                        continue

                    policy_entries = self._process_policy_statements(
                        key,
                        policy["Statement"]
                    )
                    kms_keys_with_policies.extend(policy_entries)

            return kms_keys_with_policies

        except Exception as e:
            logger.error(f"Error splitting key policies: {str(e)}")
            raise


    def _process_policy_statements(
        self,
        key: Dict,
        statements: List[Dict]
    ) -> List[Dict]:
        """
        Process individual policy statements.
        
        Args:
            key_id: KMS key ID
            key: Dictionary of key data
            statements: List of policy statements
            
        Returns:
            List of processed policy entries
        """
        entries = []

        for statement in statements:
            policy_entry = {
                "Date": datetime.now().strftime("%Y-%m-%d"),
                "AccountNumber": self.account_number,
                "AccountName": self.account_name,
                "Region": self.region,
                "KeyId": key.get("KeyId"),
                "Aliases": '; '.join(key.get("Aliases")),
                "Tags": str(key.get("Tags")).replace(",", ";"),
                "CreationDate": key.get("CreationDate"),
                "KeyState": key.get("KeyState"),
                "DeletionDate": key.get("DeletionDate"),
                "Enabled": key.get("Enabled"),
                "Description": key.get("Description"),
                "KeyUsage": key.get("KeyUsage"),
                "Origin": key.get("Origin"),
                "KeyManager": key.get("KeyManager"),
                "KeySpec": key.get("KeySpec"),
                "Arn": key.get("Arn"),
                "KeyRotationEnabled": key.get("KeyRotationEnabled"),
                "NextKeyRotation": key.get("NextKeyRotation"),
                # Rotation configuration (GetKeyRotationStatus) ...
                "RotationPeriodInDays": key.get("RotationPeriodInDays"),
                # ... and rotation history (ListKeyRotations). The counts and the
                # first/last dates are the queryable facts; RotationDates is the
                # full history joined for display only.
                "RotationHistoryStatus": key.get("RotationHistoryStatus"),
                "RotationCount": key.get("RotationCount"),
                "AutomaticRotationCount": key.get("AutomaticRotationCount"),
                "OnDemandRotationCount": key.get("OnDemandRotationCount"),
                "FirstRotationDate": key.get("FirstRotationDate"),
                "LastRotationDate": key.get("LastRotationDate"),
                "LastRotationType": key.get("LastRotationType"),
                "CurrentKeyMaterialId": key.get("CurrentKeyMaterialId"),
                "RotationDates": key.get("RotationDates"),
                # Multi-Region layout. A primary cannot be deleted while any
                # replica still exists, so this gates "can we delete this key".
                "MultiRegion": key.get("MultiRegion"),
                "MultiRegionKeyType": key.get("MultiRegionKeyType"),
                "MultiRegionPrimaryArn": key.get("MultiRegionPrimaryArn"),
                "MultiRegionPrimaryRegion": key.get("MultiRegionPrimaryRegion"),
                "MultiRegionReplicaCount": key.get("MultiRegionReplicaCount"),
                "MultiRegionReplicaRegions": key.get("MultiRegionReplicaRegions"),
                # Deletion and key-material detail, all from DescribeKey.
                "PendingDeletionWindowInDays": key.get("PendingDeletionWindowInDays"),
                "ValidTo": key.get("ValidTo"),
                "ExpirationModel": key.get("ExpirationModel"),
                # Custom key store backing, if any.
                "CustomKeyStoreId": key.get("CustomKeyStoreId"),
                "CustomKeyStoreName": key.get("CustomKeyStoreName"),
                "CustomKeyStoreType": key.get("CustomKeyStoreType"),
                "CustomKeyStoreConnectionState": key.get("CustomKeyStoreConnectionState"),
                "CloudHsmClusterId": key.get("CloudHsmClusterId"),
                "XksKeyId": key.get("XksKeyId"),
                # Supported algorithms, which vary by KeySpec.
                "EncryptionAlgorithms": key.get("EncryptionAlgorithms"),
                "SigningAlgorithms": key.get("SigningAlgorithms"),
                "MacAlgorithms": key.get("MacAlgorithms"),
                "KeyAgreementAlgorithms": key.get("KeyAgreementAlgorithms"),
                "LastUsedStatus": key.get("LastUsedStatus"),
                # Whether the key policy let us read the key at all. Defaults to
                # Readable so rows built before the collector set it keep their
                # meaning.
                "ReadStatus": key.get("ReadStatus") or "Readable",
            }

            # Add statement-specific details
            self._add_statement_details(policy_entry, statement)

            entries.append(policy_entry)

        return entries

    def _add_statement_details(self, policy_entry: Dict, statement: Dict) -> None:
        """
        Add statement-specific details to policy entry.
        
        Args:
            policy_entry: Dictionary to add details to
            statement: Policy statement to process
        """
        policy_entry["Sid"] = statement.get("Sid", "")
        policy_entry["Effect"] = statement.get("Effect", "")
        
        if "Principal" in statement:
            principal = statement["Principal"]
            if isinstance(principal, dict):
                policy_entry["Principal"] = list(principal.keys())[0]
                principal_service = list(principal.values())[0]
                if isinstance(principal_service, list):
                    # Sorted, so the same principal set always produces the same
                    # string. See canonical() for why this matters.
                    principal_service = ";".join(canonical(principal_service))
                policy_entry["PrincipalService"] = principal_service

        if "Action" in statement:
            action = statement["Action"]
            # Keep as list for proper array storage in S3/Athena
            # Convert single string to list for consistency
            if isinstance(action, str):
                action = [action]
            policy_entry["Action"] = action

        policy_entry["Resource"] = statement.get("Resource", "")
        
        if "Condition" in statement:
            # Key order inside a condition block is not stable between runs, so
            # canonicalise before stringifying. The str() form and the comma
            # substitution are kept as they were: changing the serialisation
            # would alter every stored value and defeat the point of the fix.
            condition = str(canonical(statement["Condition"]))
            policy_entry["Condition"] = condition.replace(",", ";")
