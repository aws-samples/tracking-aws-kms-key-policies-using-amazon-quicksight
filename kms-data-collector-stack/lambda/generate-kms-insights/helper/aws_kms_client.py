import botocore
import json
import boto3
from helper.logger import logger
from datetime import datetime
from config import Config
from helper.aws_service_client import AWSServiceClient
from typing import Dict, List, Any, Optional


class KMSClient(AWSServiceClient):
    def __init__(self, account_id: str, region: str):
        """
        Initialize KMSClient with boto3 session and region.
        
        Args:
            account_id: AWS account ID
            region: AWS region name
        """
        self.account_id = account_id
        self.region = region
        # Account-scoped, so looked up once per client rather than per key.
        self._custom_key_stores: Optional[Dict[str, Dict]] = None

        try:
            self.session = self._get_assumed_role_session()
            self.kms = self.session.client('kms', region_name=region)
        except Exception as e:
            logger.error(f"Failed to initialize KMS client in {self.region} for {self.account_id}: {str(e)}")
            raise

    def _get_assumed_role_session(self) -> boto3.Session:
        return super()._get_assumed_role_session(Config.KMS_READ_ROLE)
        
    def get_key_inventory(self) -> Dict:
        """
        Collect comprehensive inventory of KMS keys and their details.
        
        Returns:
            Dictionary containing all KMS key information
        """
        try:
            kms_keys = self._get_keys()
            key_map = {"kms_keys": []}

            for kms_key in kms_keys:
                key_id = kms_key["KeyId"]
                key_object = self._build_key_object(key_id)
                if key_object:
                    key_map["kms_keys"].append(key_object)

            logger.info(f"Collected information for {len(key_map['kms_keys'])} keys")
            return key_map
        except Exception as e:
            logger.error(f"Error collecting key inventory: {str(e)}")
            raise

    def _paginate(self, operation: str, result_key: str, **kwargs) -> List:
        """
        Collect every page of a list operation.

        The KMS list APIs cap a single response at a default page size (100 for
        ListKeys, 50 for the others), so calling them bare silently truncates in
        any account that exceeds it. Every one of them has a boto3 paginator.

        Args:
            operation: boto3 method name, e.g. "list_grants"
            result_key: the response key holding the items, e.g. "Grants"
            kwargs: operation arguments, e.g. KeyId

        Returns:
            Every item across all pages
        """
        items: List[Any] = []
        for page in self.kms.get_paginator(operation).paginate(**kwargs):
            items.extend(page.get(result_key) or [])
        return items

    def _get_keys(self) -> List:
        """
        Get list of all KMS keys in the account/region.
        
        Returns:
            List of KMS key metadata
        """
        try:
            return self._paginate("list_keys", "Keys")
        except Exception as e:
            logger.error(f"Error listing keys: {str(e)}")
            return []

    def _get_custom_key_stores(self) -> Dict[str, Dict]:
        """
        Get the custom key stores in this account and region, keyed by id.

        Account-scoped rather than per-key, so it is fetched once and cached. A
        key in a custom key store behaves differently in ways the dashboards care
        about: automatic rotation is not supported, and deletion involves the
        backing CloudHSM cluster or external key manager.

        Returns:
            Mapping of CustomKeyStoreId to its list entry, empty if there are
            none or the permission is missing
        """
        if self._custom_key_stores is not None:
            return self._custom_key_stores

        self._custom_key_stores = {}
        try:
            for page in self.kms.get_paginator("describe_custom_key_stores").paginate():
                for store in page.get("CustomKeyStores") or []:
                    self._custom_key_stores[store["CustomKeyStoreId"]] = store
        except botocore.exceptions.ClientError as e:
            logger.warning(
                f"Error describing custom key stores in {self.region} for {self.account_id}: {e}"
            )
        return self._custom_key_stores

    def _build_key_object(self, key_id: str) -> Optional[Dict]:
        """
        Build comprehensive object containing all key details.
        
        Args:
            key_id: KMS key ID
            
        Returns:
            Dictionary containing key details or None if error
        """
        try:
            key_object = {"KeyId": key_id}

            # Get aliases
            aliases = self._get_aliases(key_id)
            key_object["Aliases"] = [alias["AliasName"] for alias in aliases]

            # Get policies
            policies = self._get_key_policies(key_id)
            key_object["Policies"] = policies

            # Get key metadata
            key_metadata = self._get_key_metadata(key_id)

            # Every key has a key policy and DescribeKey metadata. If either came
            # back empty, the key policy denied the read and the key could only be
            # listed. It is still reported, so the dashboard counts every key.
            key_object["ReadStatus"] = "Listed only" if not policies or not key_metadata else "Readable"

            # Without DescribeKey, fill the two fields the dashboard filters on:
            # - KeyManager: always CUSTOMER. The key policy of an AWS managed key
            #   always allows kms:Describe* and kms:Get* to the account through
            #   IAM, and AWS owned keys are not returned by ListKeys.
            # - KeyState: Unknown, because it cannot be derived.
            if not key_metadata:
                key_metadata = {"KeyManager": "CUSTOMER", "KeyState": "Unknown"}

            key_object["CreationDate"] = key_metadata.get("CreationDate")
            key_object["KeyState"] = key_metadata.get("KeyState")
            key_object["DeletionDate"] = key_metadata.get("DeletionDate")
            key_object["Enabled"] = key_metadata.get("Enabled")
            key_object["Description"] = key_metadata.get("Description")
            key_object["KeyUsage"] = key_metadata.get("KeyUsage")
            key_object["Origin"] = key_metadata.get("Origin")
            key_object["KeyManager"] = key_metadata.get("KeyManager")
            key_object["KeySpec"] = key_metadata.get("KeySpec")
            key_object["Arn"] = key_metadata.get("Arn")
            key_object["KeyRotationEnabled"] = key_metadata.get("KeyRotationEnabled")
            key_object["NextKeyRotation"] = key_metadata.get("NextKeyRotation")
            key_object["RotationPeriodInDays"] = key_metadata.get("RotationPeriodInDays")

            for field in (
                "MultiRegion", "MultiRegionKeyType", "MultiRegionPrimaryArn",
                "MultiRegionPrimaryRegion", "MultiRegionReplicaCount",
                "MultiRegionReplicaRegions", "PendingDeletionWindowInDays",
                "CustomKeyStoreId", "CloudHsmClusterId", "XksKeyId", "ValidTo",
                "ExpirationModel", "EncryptionAlgorithms", "SigningAlgorithms",
                "MacAlgorithms", "KeyAgreementAlgorithms",
            ):
                key_object[field] = key_metadata.get(field)

            # Rotation history. Separate API from the rotation setting above: this
            # is the record of rotations that have actually happened.
            rotations = self._get_key_rotations(key_id)
            key_object.update(rotations)

            # DescribeKey reports the current key material directly and does so
            # even when rotation history is denied or unsupported, so let it win
            # and fall back to the newest history entry.
            key_object["CurrentKeyMaterialId"] = (
                key_metadata.get("CurrentKeyMaterialId")
                or rotations.get("CurrentKeyMaterialId")
            )

            # Resolve the backing custom key store, if any, from the per-account
            # lookup rather than a call per key.
            store = self._get_custom_key_stores().get(
                key_object.get("CustomKeyStoreId") or "", {}
            )
            key_object["CustomKeyStoreName"] = store.get("CustomKeyStoreName")
            key_object["CustomKeyStoreType"] = store.get("CustomKeyStoreType")
            key_object["CustomKeyStoreConnectionState"] = store.get("ConnectionState")

            # Get tags
            tags = self._get_tags(key_id)
            key_object["Tags"] = tags

            # Get grants
            grants = self._get_grants(key_id)
            key_object["Grants"] = grants

            # Get last usage from the native KMS GetKeyLastUsage API. This is the
            # authoritative source for the key's 'last used' date shown in the
            # dashboards.
            last_usage = self._get_key_last_usage(key_id)
            key_object["LastUsedDate"] = last_usage["LastUsedDate"]
            key_object["LastUsedOperation"] = last_usage["LastUsedOperation"]
            key_object["LastUsedCloudTrailEventId"] = last_usage["CloudTrailEventId"]
            key_object["LastUsedKmsRequestId"] = last_usage["KmsRequestId"]
            key_object["LastUsedStatus"] = last_usage["LastUsedStatus"]

            return key_object

        except Exception as e:
            logger.warning(f"Error building key object for {key_id}: {str(e)}")
            return None

    def _get_aliases(self, key_id: str) -> List:
        """
        Get aliases for a specific key.
        
        Args:
            key_id: KMS key ID
            
        Returns:
            List of key aliases
        """
        try:
            return self._paginate("list_aliases", "Aliases", KeyId=key_id)
        except botocore.exceptions.ClientError as e:
            logger.warning(f"Error listing aliases for key {key_id}: {e}")
            return []

    def _get_key_policies(self, key_id: str) -> List:
        """
        Get all policies for a specific key.
        
        Args:
            key_id: KMS key ID
            
        Returns:
            List of key policies
        """
        try:
            policy_names = self.kms.list_key_policies(KeyId=key_id)["PolicyNames"]
            policies = []
            
            for policy_name in policy_names:
                policy = self.kms.get_key_policy(KeyId=key_id, PolicyName=policy_name)
                policies.append(json.loads(policy["Policy"]))
                
            return policies
        except botocore.exceptions.ClientError as e:
            logger.warning(f"Error getting policies for key {key_id}: {e}")
            return []

    def _get_key_metadata(self, key_id: str) -> Dict:
        """
        Get key metadata including creation date, state, deletion date, etc.
        
        Args:
            key_id: KMS key ID
            
        Returns:
            Dictionary containing key metadata
        """
        try:
            response = self.kms.describe_key(KeyId=key_id)
            metadata = response["KeyMetadata"]
            
            rotation_enabled, next_rotation, rotation_period = self._get_key_rotation_status(key_id)

            # Multi-Region layout. This decides whether a key can be deleted at
            # all: a primary cannot be deleted while replicas still exist.
            multi_region_config = metadata.get("MultiRegionConfiguration") or {}
            primary_key = multi_region_config.get("PrimaryKey") or {}
            replica_keys = multi_region_config.get("ReplicaKeys") or []
            valid_to = metadata.get("ValidTo")

            def joined(field):
                return "; ".join(metadata.get(field) or []) or None

            result = {
                "CreationDate": metadata["CreationDate"].strftime("%Y-%m-%d %H:%M:%S"),
                "KeyState": metadata.get("KeyState"),
                "Enabled": metadata.get("Enabled"),
                "Description": metadata.get("Description", ""),
                "KeyUsage": metadata.get("KeyUsage", ""),
                "Origin": metadata.get("Origin", ""),
                "KeyManager": metadata.get("KeyManager"),
                "KeySpec": metadata.get("KeySpec", ""),
                "Arn": metadata.get("Arn", ""),
                "KeyRotationEnabled": rotation_enabled,
                "NextKeyRotation": next_rotation.strftime("%Y-%m-%d %H:%M:%S") if next_rotation else None,
                "RotationPeriodInDays": rotation_period,
                # DescribeKey returns all of the below and the solution used to
                # discard them. No extra API call or permission is involved.
                "MultiRegion": metadata.get("MultiRegion"),
                "MultiRegionKeyType": multi_region_config.get("MultiRegionKeyType"),
                "MultiRegionPrimaryArn": primary_key.get("Arn"),
                "MultiRegionPrimaryRegion": primary_key.get("Region"),
                "MultiRegionReplicaCount": len(replica_keys) if multi_region_config else None,
                "MultiRegionReplicaRegions": "; ".join(
                    sorted(r.get("Region", "") for r in replica_keys)
                ) or None,
                "PendingDeletionWindowInDays": metadata.get("PendingDeletionWindowInDays"),
                "CustomKeyStoreId": metadata.get("CustomKeyStoreId"),
                "CloudHsmClusterId": metadata.get("CloudHsmClusterId"),
                "XksKeyId": (metadata.get("XksKeyConfiguration") or {}).get("Id"),
                "ValidTo": valid_to.strftime("%Y-%m-%d %H:%M:%S") if valid_to else None,
                "ExpirationModel": metadata.get("ExpirationModel"),
                "EncryptionAlgorithms": joined("EncryptionAlgorithms"),
                "SigningAlgorithms": joined("SigningAlgorithms"),
                "MacAlgorithms": joined("MacAlgorithms"),
                "KeyAgreementAlgorithms": joined("KeyAgreementAlgorithms"),
                "CurrentKeyMaterialId": metadata.get("CurrentKeyMaterialId")
                # CustomerMasterKeySpec is deliberately skipped: it is the
                # deprecated name for KeySpec and always carries the same value.
            }
            
            # Add deletion date if key is pending deletion
            if "DeletionDate" in metadata:
                result["DeletionDate"] = metadata["DeletionDate"].strftime("%Y-%m-%d %H:%M:%S")
            else:
                result["DeletionDate"] = None
                
            return result
        except botocore.exceptions.ClientError as e:
            logger.warning(f"Error getting key metadata for {key_id}: {e}")
            return {}

    def _get_tags(self, key_id: str) -> List:
        """
        Get tags for a specific key.
        
        Args:
            key_id: KMS key ID
            
        Returns:
            List of key tags
        """
        try:
            return self._paginate("list_resource_tags", "Tags", KeyId=key_id)
        except botocore.exceptions.ClientError as e:
            logger.warning(f"Error listing tags for key {key_id}: {e}")
            return []

    def _get_grants(self, key_id: str) -> List:
        """
        Get grants for a specific key.
        
        Args:
            key_id: KMS key ID
            
        Returns:
            List of key grants
        """
        try:
            return self._paginate("list_grants", "Grants", KeyId=key_id)
        except botocore.exceptions.ClientError as e:
            logger.warning(f"Error listing grants for key {key_id}: {e}")
            return []

    def _get_key_last_usage(self, key_id: str) -> Dict:
        """
        Get the last successful cryptographic-operation usage for a key using the
        native KMS GetKeyLastUsage API.

        It returns the last-used timestamp and operation directly from KMS, plus
        the originating CloudTrail event id and the date from which KMS began
        tracking usage for the key.

        Args:
            key_id: KMS key ID

        Returns:
            Dictionary with keys LastUsedDate, LastUsedOperation, CloudTrailEventId,
            KmsRequestId and LastUsedStatus. LastUsedStatus is one of:
              - "Used": the key has a recorded successful cryptographic operation
              - "Not Used": KMS has no recorded usage for the key since tracking began
              - "No Access": the key policy does not allow kms:GetKeyLastUsage, so
                usage cannot be determined (handled gracefully)
        """
        result = {
            "LastUsedDate": None,
            "LastUsedOperation": None,
            "CloudTrailEventId": None,
            "KmsRequestId": None,
            "LastUsedStatus": "No Access",
        }
        try:
            response = self.kms.get_key_last_usage(KeyId=key_id)

            # KeyLastUsage is an empty object if the key has not been used since
            # tracking began.
            last_usage = response.get("KeyLastUsage") or {}
            timestamp = last_usage.get("Timestamp")
            if timestamp:
                result["LastUsedDate"] = timestamp.strftime("%Y-%m-%d %H:%M:%S")
                result["LastUsedOperation"] = last_usage.get("Operation")
                result["CloudTrailEventId"] = last_usage.get("CloudTrailEventId")
                result["KmsRequestId"] = last_usage.get("KmsRequestId")
                result["LastUsedStatus"] = "Used"
            else:
                # Call succeeded but KMS has no recorded usage for this key.
                result["LastUsedStatus"] = "Not Used"
        except botocore.exceptions.ClientError as e:
            # A key whose key policy does not delegate kms:GetKeyLastUsage to IAM
            # returns AccessDeniedException; we cannot determine its usage.
            logger.warning(f"Error getting last usage for key {key_id}: {e}")
            result["LastUsedStatus"] = "No Access"

        return result

    def _get_key_rotation_status(self, key_id: str) -> tuple:
        """
        Get the rotation *configuration* for a specific key.

        This answers "is automatic rotation switched on, how often, and when does
        it next fire". It says nothing about rotations that have already happened
        -- see _get_key_rotations for that.

        Args:
            key_id: KMS key ID

        Returns:
            Tuple of (rotation_enabled, next_rotation_date, rotation_period_in_days)
        """
        try:
            response = self.kms.get_key_rotation_status(KeyId=key_id)
            return (
                response["KeyRotationEnabled"], 
                response.get("NextRotationDate"),
                response.get("RotationPeriodInDays")
            )
        except botocore.exceptions.ClientError as e:
            logger.warning(f"Error getting rotation status for key {key_id}: {e}")
            return (False, None, None)

    def _get_key_rotations(self, key_id: str) -> Dict:
        """
        Get the rotation history for a key from the KMS ListKeyRotations API.

        ListKeyRotations is the only source for rotations that have actually
        happened. GetKeyRotationStatus only reports the setting, so a key with
        rotation switched on last month has not rotated yet, and a key rotated on
        demand may have the setting switched off. The two are different questions.

        Each history entry carries a RotationDate, a RotationType (AUTOMATIC or
        ON_DEMAND) and the KeyMaterialId with its KeyMaterialState. The original
        creation of the key material is not a rotation and is not listed, so a
        key created and never rotated returns an empty list.

        Args:
            key_id: KMS key ID. Aliases are rejected by this API with
                InvalidArnException, so always pass the id or ARN.

        Returns:
            Dictionary of per-key scalars plus a readable joined history. The
            scalars are what the dashboards filter and sort on; RotationDates is
            a display-only column. RotationHistoryStatus is one of:
              - "Rotated": at least one rotation on record
              - "Never Rotated": the call succeeded and there are no rotations
              - "Not Supported": the key cannot report rotations, e.g. imported
                key material, a custom key store, or an asymmetric key
              - "No Access": the key policy does not allow kms:ListKeyRotations
        """
        result = {
            "RotationCount": 0,
            "AutomaticRotationCount": 0,
            "OnDemandRotationCount": 0,
            "FirstRotationDate": None,
            "LastRotationDate": None,
            "LastRotationType": None,
            "CurrentKeyMaterialId": None,
            "RotationDates": None,
            "RotationHistoryStatus": "No Access",
        }

        rotations: List[Dict[str, Any]] = []
        try:
            rotations = self._paginate("list_key_rotations", "Rotations", KeyId=key_id)
        except botocore.exceptions.ClientError as e:
            code = e.response.get("Error", {}).get("Code", "")
            if code == "UnsupportedOperationException":
                result["RotationHistoryStatus"] = "Not Supported"
            logger.warning(f"Error listing rotations for key {key_id}: {e}")
            return result

        if not rotations:
            result["RotationHistoryStatus"] = "Never Rotated"
            return result

        # The API returns oldest first, but sort explicitly so first/last are not
        # at the mercy of response ordering.
        rotations.sort(key=lambda r: r["RotationDate"])

        def stamp(rotation):
            return rotation["RotationDate"].strftime("%Y-%m-%d %H:%M:%S")

        current = next(
            (r for r in rotations if r.get("KeyMaterialState") == "CURRENT"), None
        )

        result.update(
            {
                "RotationCount": len(rotations),
                "AutomaticRotationCount": sum(
                    1 for r in rotations if r.get("RotationType") == "AUTOMATIC"
                ),
                "OnDemandRotationCount": sum(
                    1 for r in rotations if r.get("RotationType") == "ON_DEMAND"
                ),
                "FirstRotationDate": stamp(rotations[0]),
                "LastRotationDate": stamp(rotations[-1]),
                "LastRotationType": rotations[-1].get("RotationType"),
                "CurrentKeyMaterialId": (current or {}).get("KeyMaterialId"),
                "RotationDates": "; ".join(
                    f"{stamp(r)} ({r.get('RotationType', 'UNKNOWN')})" for r in rotations
                ),
                "RotationHistoryStatus": "Rotated",
            }
        )
        return result

    def get_current_date_path(self) -> str:
        """
        Get current date folder path in YYYY/MM/DD format.
        
        Returns:
            String containing date path
        """
        return datetime.now().strftime("%Y/%m/%d")
