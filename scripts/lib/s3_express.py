#!/usr/bin/env python3
"""Zero-dependency S3 Express One Zone & S3 Control protocol client and contract library.

Provides:
- Complete 128-operation S3 Express compatibility matrix (51 target = 20 regional +
  18 zonal + 13 S3 Control; 66 unsupported; 11 unclassified).
- Dual addressing modes:
  * Standard virtual-host Express DNS mode (``dns``)
  * Custom-endpoint ``Host``-header mode (``host-header``) for local/CI/Spot VPC clusters
- SigV4 header and presigned-URL signers supporting ``s3express``, ``s3``, and
  ``s3control`` services, ``x-amz-s3session-token`` / ``X-Amz-S3session-Token``,
  and exact raw ``Host`` transmission without duplicate headers.
- Pure-Python CRC32 (IEEE), CRC32C (Castagnoli), and CRC64NVME checksums plus
  exact GF(2) length-parameterized CRC combination for AppendObject / MPU validation.
- Strict XML request builders, response parsers (including HTTP 200 embedded errors),
  and secret/token/presigned-URL redaction helpers.
"""

from __future__ import annotations

import base64
from dataclasses import dataclass
import datetime
import email.utils
import hashlib
import hmac
import http.client
import json
import os
import re
import secrets
import ssl
import struct
import time
from typing import Any, Mapping, Sequence
import urllib.parse
import xml.etree.ElementTree as ET
import zlib

from scripts.lib.s3_sigv4 import (
    CaseFailed,
    EndpointUnavailable,
    Response,
    UNSIGNED_PAYLOAD,
    canonical_query_string,
    deterministic_bytes,
    hmac_sha256,
    parse_query_pairs,
    sha256_b64,
    sha256_hex,
    uri_encode,
    xml_find_all,
    xml_find_text,
)

S3_XMLNS = "http://s3.amazonaws.com/doc/2006-03-01/"
S3CONTROL_XMLNS = "http://awss3control.amazonaws.com/doc/2018-08-20/"

DEFAULT_REGION = "us-east-1"
DEFAULT_AZ_ID = "use1-az1"
DEFAULT_ALT_AZ_ID = "use1-az2"
DEFAULT_EXPRESS_DOMAIN = "amazonaws.com"
DEFAULT_ACCOUNT_ID = "123456789012"

# Exact 6 operations permitted by ReadOnly CreateSession credentials.
READONLY_SESSION_OPS: frozenset[str] = frozenset(
    {
        "GetObject",
        "GetObjectAttributes",
        "HeadObject",
        "ListMultipartUploads",
        "ListObjectsV2",
        "ListParts",
    }
)

# Exact 17 zonal data operations permitted via Directory Bucket Access Points
# (all 18 zonal target ops EXCEPT RenameObject).
ACCESS_POINT_ALLOWED_OPS: frozenset[str] = frozenset(
    {
        "AbortMultipartUpload",
        "CompleteMultipartUpload",
        "CopyObject",
        "CreateMultipartUpload",
        "CreateSession",
        "DeleteObject",
        "DeleteObjects",
        "GetObject",
        "GetObjectAttributes",
        "HeadBucket",
        "HeadObject",
        "ListMultipartUploads",
        "ListObjectsV2",
        "ListParts",
        "PutObject",
        "UploadPart",
        "UploadPartCopy",
    }
)

# Exact 11 target operations requiring dedicated RustFS handler registration.
MISSING_HANDLER_TARGET_OPS: tuple[str, ...] = (
    "CreateSession",
    "DeleteBucketInventoryConfiguration",
    "DeleteBucketMetricsConfiguration",
    "GetBucketInventoryConfiguration",
    "GetBucketMetricsConfiguration",
    "ListBucketInventoryConfigurations",
    "ListBucketMetricsConfigurations",
    "ListDirectoryBuckets",
    "PutBucketInventoryConfiguration",
    "PutBucketMetricsConfiguration",
    "RenameObject",
)

# All 11 E2E scenario groups from CLIENT_TEST_PLAN.md.
E2E_GROUPS: tuple[str, ...] = tuple(f"E2E-{i:02d}" for i in range(1, 12))


@dataclass(frozen=True)
class ExpressOperationSpec:
    operation: str
    classification: str  # target | unsupported | unclassified
    source: str  # s3_model | s3_control
    endpoint: str  # regional | zonal | regional_control | n/a
    primary_directory_action: str | None = None
    default_credential_profile: str | None = None  # iam | session_rw | session_ro_or_rw
    e2e_group: str | None = None
    via_directory_access_point: bool = False
    http_method: str = ""
    http_scope: str = "bucket"  # bucket | object | service | control
    http_query: str = ""
    sample_body: str = ""


def _build_target_regional_ops() -> tuple[ExpressOperationSpec, ...]:
    rows = [
        ("CreateBucket", "s3express:CreateBucket", "E2E-01", "PUT", "bucket", ""),
        ("DeleteBucket", "s3express:DeleteBucket", "E2E-01", "DELETE", "bucket", ""),
        ("DeleteBucketEncryption", "s3express:PutEncryptionConfiguration", "E2E-05", "DELETE", "bucket", "encryption"),
        ("DeleteBucketInventoryConfiguration", "s3express:PutInventoryConfiguration", "E2E-04", "DELETE", "bucket", "inventory&id=inv-1"),
        ("DeleteBucketLifecycle", "s3express:PutLifecycleConfiguration", "E2E-04", "DELETE", "bucket", "lifecycle"),
        ("DeleteBucketMetricsConfiguration", "s3express:PutMetricsConfiguration", "E2E-04", "DELETE", "bucket", "metrics&id=m-1"),
        ("DeleteBucketPolicy", "s3express:DeleteBucketPolicy", "E2E-04", "DELETE", "bucket", "policy"),
        ("GetBucketEncryption", "s3express:GetEncryptionConfiguration", "E2E-05", "GET", "bucket", "encryption"),
        ("GetBucketInventoryConfiguration", "s3express:GetInventoryConfiguration", "E2E-04", "GET", "bucket", "inventory&id=inv-1"),
        ("GetBucketLifecycleConfiguration", "s3express:GetLifecycleConfiguration", "E2E-04", "GET", "bucket", "lifecycle"),
        ("GetBucketMetricsConfiguration", "s3express:GetMetricsConfiguration", "E2E-04", "GET", "bucket", "metrics&id=m-1"),
        ("GetBucketPolicy", "s3express:GetBucketPolicy", "E2E-04", "GET", "bucket", "policy"),
        ("ListBucketInventoryConfigurations", "s3express:GetInventoryConfiguration", "E2E-04", "GET", "bucket", "inventory"),
        ("ListBucketMetricsConfigurations", "s3express:GetMetricsConfiguration", "E2E-04", "GET", "bucket", "metrics"),
        ("ListDirectoryBuckets", "s3express:ListAllMyDirectoryBuckets", "E2E-01", "GET", "service", ""),
        ("PutBucketEncryption", "s3express:PutEncryptionConfiguration", "E2E-05", "PUT", "bucket", "encryption"),
        ("PutBucketInventoryConfiguration", "s3express:PutInventoryConfiguration", "E2E-04", "PUT", "bucket", "inventory&id=inv-1"),
        ("PutBucketLifecycleConfiguration", "s3express:PutLifecycleConfiguration", "E2E-04", "PUT", "bucket", "lifecycle"),
        ("PutBucketMetricsConfiguration", "s3express:PutMetricsConfiguration", "E2E-04", "PUT", "bucket", "metrics&id=m-1"),
        ("PutBucketPolicy", "s3express:PutBucketPolicy", "E2E-04", "PUT", "bucket", "policy"),
    ]
    return tuple(
        ExpressOperationSpec(
            operation=op,
            classification="target",
            source="s3_model",
            endpoint="regional",
            primary_directory_action=action,
            default_credential_profile="iam",
            e2e_group=grp,
            via_directory_access_point=False,
            http_method=method,
            http_scope=scope,
            http_query=query,
        )
        for op, action, grp, method, scope, query in rows
    )


def _build_target_zonal_ops() -> tuple[ExpressOperationSpec, ...]:
    rows = [
        ("AbortMultipartUpload", "session_rw", "E2E-09", True, "DELETE", "object", "uploadId=u1"),
        ("CompleteMultipartUpload", "session_rw", "E2E-09", True, "POST", "object", "uploadId=u1"),
        ("CopyObject", "iam", "E2E-09", True, "PUT", "object", ""),
        ("CreateMultipartUpload", "session_rw", "E2E-09", True, "POST", "object", "uploads"),
        ("CreateSession", "iam", "E2E-02", True, "GET", "bucket", "session"),
        ("DeleteObject", "session_rw", "E2E-08", True, "DELETE", "object", ""),
        ("DeleteObjects", "session_rw", "E2E-08", True, "POST", "bucket", "delete"),
        ("GetObject", "session_ro_or_rw", "E2E-11", True, "GET", "object", ""),
        ("GetObjectAttributes", "session_ro_or_rw", "E2E-11", True, "GET", "object", "attributes"),
        ("HeadBucket", "iam", "E2E-01", True, "HEAD", "bucket", ""),
        ("HeadObject", "session_ro_or_rw", "E2E-11", True, "HEAD", "object", ""),
        ("ListMultipartUploads", "session_ro_or_rw", "E2E-09", True, "GET", "bucket", "uploads"),
        ("ListObjectsV2", "session_ro_or_rw", "E2E-08", True, "GET", "bucket", "list-type=2"),
        ("ListParts", "session_ro_or_rw", "E2E-09", True, "GET", "object", "uploadId=u1"),
        ("PutObject", "session_rw", "E2E-06", True, "PUT", "object", ""),
        ("RenameObject", "session_rw", "E2E-07", False, "PUT", "object", "renameObject"),
        ("UploadPart", "session_rw", "E2E-09", True, "PUT", "object", "partNumber=1&uploadId=u1"),
        ("UploadPartCopy", "iam", "E2E-09", True, "PUT", "object", "partNumber=1&uploadId=u1"),
    ]
    return tuple(
        ExpressOperationSpec(
            operation=op,
            classification="target",
            source="s3_model",
            endpoint="zonal",
            primary_directory_action="s3express:CreateSession",
            default_credential_profile=profile,
            e2e_group=grp,
            via_directory_access_point=via_ap,
            http_method=method,
            http_scope=scope,
            http_query=query,
        )
        for op, profile, grp, via_ap, method, scope, query in rows
    )


def _build_target_s3control_ops() -> tuple[ExpressOperationSpec, ...]:
    rows = [
        ("CreateAccessPoint", "s3express:CreateAccessPoint", "PUT", ""),
        ("DeleteAccessPoint", "s3express:DeleteAccessPoint", "DELETE", ""),
        ("DeleteAccessPointPolicy", "s3express:DeleteAccessPointPolicy", "DELETE", ""),
        ("DeleteAccessPointScope", "s3express:DeleteAccessPointScope", "DELETE", ""),
        ("GetAccessPoint", "s3express:GetAccessPoint", "GET", ""),
        ("GetAccessPointPolicy", "s3express:GetAccessPointPolicy", "GET", ""),
        ("GetAccessPointScope", "s3express:GetAccessPointScope", "GET", ""),
        ("ListAccessPointsForDirectoryBuckets", "s3express:ListAccessPointsForDirectoryBuckets", "GET", ""),
        ("ListTagsForResource", "s3express:ListTagsForResource", "GET", ""),
        ("PutAccessPointPolicy", "s3express:PutAccessPointPolicy", "PUT", ""),
        ("PutAccessPointScope", "s3express:PutAccessPointScope", "PUT", ""),
        ("TagResource", "s3express:TagResource", "POST", ""),
        ("UntagResource", "s3express:UntagResource", "DELETE", ""),
    ]
    return tuple(
        ExpressOperationSpec(
            operation=op,
            classification="target",
            source="s3_control",
            endpoint="regional_control",
            primary_directory_action=action,
            default_credential_profile="iam",
            e2e_group="E2E-03",
            via_directory_access_point=False,
            http_method=method,
            http_scope="control",
            http_query=query,
        )
        for op, action, method, query in rows
    )


def _build_unsupported_ops() -> tuple[ExpressOperationSpec, ...]:
    rows = [
        ("DeleteBucketAnalyticsConfiguration", "DELETE", "bucket", "analytics&id=a1", ""),
        ("DeleteBucketCors", "DELETE", "bucket", "cors", ""),
        ("DeleteBucketIntelligentTieringConfiguration", "DELETE", "bucket", "intelligent-tiering&id=it1", ""),
        ("DeleteBucketOwnershipControls", "DELETE", "bucket", "ownershipControls", ""),
        ("DeleteBucketReplication", "DELETE", "bucket", "replication", ""),
        ("DeleteBucketTagging", "DELETE", "bucket", "tagging", ""),
        ("DeleteBucketWebsite", "DELETE", "bucket", "website", ""),
        ("DeleteObjectAnnotation", "DELETE", "object", "annotations&annotationId=ann1", ""),
        ("DeleteObjectTagging", "DELETE", "object", "tagging", ""),
        ("DeletePublicAccessBlock", "DELETE", "bucket", "publicAccessBlock", ""),
        ("GetBucketAccelerateConfiguration", "GET", "bucket", "accelerate", ""),
        ("GetBucketAcl", "GET", "bucket", "acl", ""),
        ("GetBucketAnalyticsConfiguration", "GET", "bucket", "analytics&id=a1", ""),
        ("GetBucketCors", "GET", "bucket", "cors", ""),
        ("GetBucketDefaultStorageClass", "GET", "bucket", "defaultStorageClass", ""),
        ("GetBucketIntelligentTieringConfiguration", "GET", "bucket", "intelligent-tiering&id=it1", ""),
        ("GetBucketLocation", "GET", "bucket", "location", ""),
        ("GetBucketLogging", "GET", "bucket", "logging", ""),
        ("GetBucketNotificationConfiguration", "GET", "bucket", "notification", ""),
        ("GetBucketOwnershipControls", "GET", "bucket", "ownershipControls", ""),
        ("GetBucketPolicyStatus", "GET", "bucket", "policyStatus", ""),
        ("GetBucketReplication", "GET", "bucket", "replication", ""),
        ("GetBucketRequestPayment", "GET", "bucket", "requestPayment", ""),
        ("GetBucketTagging", "GET", "bucket", "tagging", ""),
        ("GetBucketVersioning", "GET", "bucket", "versioning", ""),
        ("GetBucketWebsite", "GET", "bucket", "website", ""),
        ("GetObjectAcl", "GET", "object", "acl", ""),
        ("GetObjectAnnotation", "GET", "object", "annotations&annotationId=ann1", ""),
        ("GetObjectLegalHold", "GET", "object", "legal-hold", ""),
        ("GetObjectLockConfiguration", "GET", "bucket", "object-lock", ""),
        ("GetObjectRetention", "GET", "object", "retention", ""),
        ("GetObjectTagging", "GET", "object", "tagging", ""),
        ("GetObjectTorrent", "GET", "object", "torrent", ""),
        ("GetPart", "GET", "object", "part&partNumber=1", ""),
        ("GetPublicAccessBlock", "GET", "bucket", "publicAccessBlock", ""),
        ("ListBucketAnalyticsConfigurations", "GET", "bucket", "analytics", ""),
        ("ListBucketIntelligentTieringConfigurations", "GET", "bucket", "intelligent-tiering", ""),
        ("ListBuckets", "GET", "service", "", ""),
        ("ListObjectAnnotations", "GET", "object", "annotations", ""),
        ("ListObjectVersions", "GET", "bucket", "versions", ""),
        ("ListObjects", "GET", "bucket", "", ""),
        ("PutBucketAccelerateConfiguration", "PUT", "bucket", "accelerate", "<AccelerateConfiguration><Status>Enabled</Status></AccelerateConfiguration>"),
        ("PutBucketAcl", "PUT", "bucket", "acl", ""),
        ("PutBucketAnalyticsConfiguration", "PUT", "bucket", "analytics&id=a1", "<AnalyticsConfiguration><Id>a1</Id></AnalyticsConfiguration>"),
        ("PutBucketCors", "PUT", "bucket", "cors", "<CORSConfiguration><CORSRule><AllowedOrigin>*</AllowedOrigin><AllowedMethod>GET</AllowedMethod></CORSRule></CORSConfiguration>"),
        ("PutBucketDefaultStorageClass", "PUT", "bucket", "defaultStorageClass", "<DefaultStorageClassConfiguration><StorageClass>STANDARD</StorageClass></DefaultStorageClassConfiguration>"),
        ("PutBucketIntelligentTieringConfiguration", "PUT", "bucket", "intelligent-tiering&id=it1", "<IntelligentTieringConfiguration><Id>it1</Id><Status>Enabled</Status></IntelligentTieringConfiguration>"),
        ("PutBucketLogging", "PUT", "bucket", "logging", "<BucketLoggingStatus/>"),
        ("PutBucketNotificationConfiguration", "PUT", "bucket", "notification", "<NotificationConfiguration/>"),
        ("PutBucketOwnershipControls", "PUT", "bucket", "ownershipControls", "<OwnershipControls><Rule><ObjectOwnership>BucketOwnerEnforced</ObjectOwnership></Rule></OwnershipControls>"),
        ("PutBucketReplication", "PUT", "bucket", "replication", "<ReplicationConfiguration><Role>arn:aws:iam::123456789012:role/r</Role></ReplicationConfiguration>"),
        ("PutBucketRequestPayment", "PUT", "bucket", "requestPayment", "<RequestPaymentConfiguration><Payer>BucketOwner</Payer></RequestPaymentConfiguration>"),
        ("PutBucketTagging", "PUT", "bucket", "tagging", "<Tagging><TagSet><Tag><Key>k</Key><Value>v</Value></Tag></TagSet></Tagging>"),
        ("PutBucketVersioning", "PUT", "bucket", "versioning", "<VersioningConfiguration><Status>Enabled</Status></VersioningConfiguration>"),
        ("PutBucketWebsite", "PUT", "bucket", "website", "<WebsiteConfiguration><IndexDocument><Suffix>index.html</Suffix></IndexDocument></WebsiteConfiguration>"),
        ("PutObjectAcl", "PUT", "object", "acl", ""),
        ("PutObjectAnnotation", "PUT", "object", "annotations&annotationId=ann1", "<Annotation/>"),
        ("PutObjectLegalHold", "PUT", "object", "legal-hold", "<LegalHold><Status>ON</Status></LegalHold>"),
        ("PutObjectLockConfiguration", "PUT", "bucket", "object-lock", "<ObjectLockConfiguration><ObjectLockEnabled>Enabled</ObjectLockEnabled></ObjectLockConfiguration>"),
        ("PutObjectRetention", "PUT", "object", "retention", "<Retention><Mode>GOVERNANCE</Mode><RetainUntilDate>2030-01-01T00:00:00Z</RetainUntilDate></Retention>"),
        ("PutObjectTagging", "PUT", "object", "tagging", "<Tagging><TagSet><Tag><Key>k</Key><Value>v</Value></Tag></TagSet></Tagging>"),
        ("PutPublicAccessBlock", "PUT", "bucket", "publicAccessBlock", "<PublicAccessBlockConfiguration><BlockPublicAcls>true</BlockPublicAcls></PublicAccessBlockConfiguration>"),
        ("RestoreObject", "POST", "object", "restore", "<RestoreRequest><Days>1</Days></RestoreRequest>"),
        ("SelectObjectContent", "POST", "object", "select&select-type=2", "<SelectObjectContentRequest><Expression>SELECT * FROM S3Object</Expression><ExpressionType>SQL</ExpressionType><InputSerialization><CSV/></InputSerialization><OutputSerialization><CSV/></OutputSerialization></SelectObjectContentRequest>"),
        ("UpdateObjectEncryption", "PUT", "object", "encryption", "<ObjectEncryption/>"),
        ("WriteGetObjectResponse", "POST", "service", "WriteGetObjectResponse", ""),
    ]
    return tuple(
        ExpressOperationSpec(
            operation=op,
            classification="unsupported",
            source="s3_model",
            endpoint="zonal" if scope == "object" else ("regional" if scope == "bucket" else "n/a"),
            e2e_group="E2E-10",
            http_method=method,
            http_scope=scope,
            http_query=query,
            sample_body=body,
        )
        for op, method, scope, query, body in rows
    )


def _build_unclassified_ops() -> tuple[ExpressOperationSpec, ...]:
    rows = [
        ("CreateBucketMetadataConfiguration", "POST", "bucket", "metadataConfiguration", "<MetadataConfiguration/>"),
        ("CreateBucketMetadataTableConfiguration", "POST", "bucket", "metadataTable", "<MetadataTableConfiguration/>"),
        ("DeleteBucketMetadataConfiguration", "DELETE", "bucket", "metadataConfiguration", ""),
        ("DeleteBucketMetadataTableConfiguration", "DELETE", "bucket", "metadataTable", ""),
        ("GetBucketAbac", "GET", "bucket", "abac", ""),
        ("GetBucketMetadataConfiguration", "GET", "bucket", "metadataConfiguration", ""),
        ("GetBucketMetadataTableConfiguration", "GET", "bucket", "metadataTable", ""),
        ("PutBucketAbac", "PUT", "bucket", "abac", "<AbacStatus><Status>Enabled</Status></AbacStatus>"),
        ("UpdateBucketMetadataAnnotationTableConfiguration", "PUT", "bucket", "metadataAnnotationTable", "<AnnotationTableConfiguration/>"),
        ("UpdateBucketMetadataInventoryTableConfiguration", "PUT", "bucket", "metadataInventoryTable", "<InventoryTableConfiguration/>"),
        ("UpdateBucketMetadataJournalTableConfiguration", "PUT", "bucket", "metadataJournalTable", "<JournalTableConfiguration/>"),
    ]
    return tuple(
        ExpressOperationSpec(
            operation=op,
            classification="unclassified",
            source="s3_model",
            endpoint="regional",
            e2e_group="E2E-10",
            http_method=method,
            http_scope=scope,
            http_query=query,
            sample_body=body,
        )
        for op, method, scope, query, body in rows
    )


TARGET_REGIONAL_OPS: tuple[ExpressOperationSpec, ...] = _build_target_regional_ops()
TARGET_ZONAL_OPS: tuple[ExpressOperationSpec, ...] = _build_target_zonal_ops()
TARGET_S3CONTROL_OPS: tuple[ExpressOperationSpec, ...] = _build_target_s3control_ops()
TARGET_ALL_OPS: tuple[ExpressOperationSpec, ...] = (
    TARGET_REGIONAL_OPS + TARGET_ZONAL_OPS + TARGET_S3CONTROL_OPS
)
UNSUPPORTED_OPS: tuple[ExpressOperationSpec, ...] = _build_unsupported_ops()
UNCLASSIFIED_OPS: tuple[ExpressOperationSpec, ...] = _build_unclassified_ops()
ALL_OPERATIONS: tuple[ExpressOperationSpec, ...] = (
    TARGET_ALL_OPS + UNSUPPORTED_OPS + UNCLASSIFIED_OPS
)
OPERATIONS_BY_NAME: dict[str, ExpressOperationSpec] = {
    spec.operation: spec for spec in ALL_OPERATIONS
}


def operation_matrix_summary() -> dict[str, int]:
    return {
        "model": len(TARGET_REGIONAL_OPS) + len(TARGET_ZONAL_OPS) + len(UNSUPPORTED_OPS) + len(UNCLASSIFIED_OPS),
        "target_s3_model": len(TARGET_REGIONAL_OPS) + len(TARGET_ZONAL_OPS),
        "target_regional": len(TARGET_REGIONAL_OPS),
        "target_zonal": len(TARGET_ZONAL_OPS),
        "target_s3control": len(TARGET_S3CONTROL_OPS),
        "total_target": len(TARGET_ALL_OPS),
        "unsupported": len(UNSUPPORTED_OPS),
        "unclassified": len(UNCLASSIFIED_OPS),
        "total_all": len(ALL_OPERATIONS),
        "readonly_session_ops": len(READONLY_SESSION_OPS),
        "access_point_allowed_ops": len(ACCESS_POINT_ALLOWED_OPS),
    }


# ---------------------------------------------------------------------------
# Pure-Python CRC32, CRC32C, CRC64NVME + GF(2) CRC Combine
# ---------------------------------------------------------------------------


def _make_crc_table(poly_reflected: int, width: int) -> tuple[int, ...]:
    table: list[int] = []
    for byte in range(256):
        crc = byte
        for _ in range(8):
            if crc & 1:
                crc = (crc >> 1) ^ poly_reflected
            else:
                crc >>= 1
        table.append(crc)
    del width
    return tuple(table)


_CRC32_POLY_REF = 0xEDB88320
_CRC32C_POLY_REF = 0x82F63B78
_CRC64NVME_POLY_REF = 0x9A6C9329AC4BC9B5

_CRC32C_TABLE = _make_crc_table(_CRC32C_POLY_REF, 32)
_CRC64NVME_TABLE = _make_crc_table(_CRC64NVME_POLY_REF, 64)


def crc32_int(data: bytes, init: int = 0) -> int:
    return zlib.crc32(data, init) & 0xFFFFFFFF


def crc32c_int(data: bytes, init: int = 0) -> int:
    crc = (init ^ 0xFFFFFFFF) & 0xFFFFFFFF
    table = _CRC32C_TABLE
    for b in data:
        crc = table[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return (crc ^ 0xFFFFFFFF) & 0xFFFFFFFF


def crc64nvme_int(data: bytes, init: int = 0) -> int:
    crc = (init ^ 0xFFFFFFFFFFFFFFFF) & 0xFFFFFFFFFFFFFFFF
    table = _CRC64NVME_TABLE
    for b in data:
        crc = table[(crc ^ b) & 0xFF] ^ (crc >> 8)
    return (crc ^ 0xFFFFFFFFFFFFFFFF) & 0xFFFFFFFFFFFFFFFF


def _gf2_matrix_times(mat: Sequence[int], vec: int) -> int:
    acc = 0
    idx = 0
    while vec:
        if vec & 1:
            acc ^= mat[idx]
        vec >>= 1
        idx += 1
    return acc


def _gf2_matrix_square(mat: Sequence[int]) -> list[int]:
    return [_gf2_matrix_times(mat, row) for row in mat]


def _crc_combine(crc1: int, crc2: int, len2: int, *, poly_reflected: int, width: int) -> int:
    """Exact GF(2) CRC combination for reflected CRCs: combine(crc(A), crc(B), len(B)) == crc(A + B)."""
    mask = (1 << width) - 1
    crc1 &= mask
    crc2 &= mask
    if len2 <= 0:
        return crc1

    odd = [0] * width
    odd[0] = poly_reflected
    row = 1
    for i in range(1, width):
        odd[i] = row
        row <<= 1

    even = _gf2_matrix_square(odd)
    odd = _gf2_matrix_square(even)

    remaining = len2
    while True:
        even = _gf2_matrix_square(odd)
        if remaining & 1:
            crc1 = _gf2_matrix_times(even, crc1)
        remaining >>= 1
        if remaining == 0:
            break
        odd = _gf2_matrix_square(even)
        if remaining & 1:
            crc1 = _gf2_matrix_times(odd, crc1)
        remaining >>= 1
        if remaining == 0:
            break

    return (crc1 ^ crc2) & mask


def crc32_combine(crc1: int, crc2: int, len2: int) -> int:
    return _crc_combine(crc1, crc2, len2, poly_reflected=_CRC32_POLY_REF, width=32)


def crc32c_combine(crc1: int, crc2: int, len2: int) -> int:
    return _crc_combine(crc1, crc2, len2, poly_reflected=_CRC32C_POLY_REF, width=32)


def crc64nvme_combine(crc1: int, crc2: int, len2: int) -> int:
    return _crc_combine(crc1, crc2, len2, poly_reflected=_CRC64NVME_POLY_REF, width=64)


def crc32_b64(data: bytes) -> str:
    return base64.b64encode(struct.pack("!I", crc32_int(data))).decode("ascii")


def crc32c_b64(data: bytes) -> str:
    return base64.b64encode(struct.pack("!I", crc32c_int(data))).decode("ascii")


def crc64nvme_b64(data: bytes) -> str:
    return base64.b64encode(struct.pack("!Q", crc64nvme_int(data))).decode("ascii")


def crc32_int_from_b64(val: str) -> int:
    return struct.unpack("!I", base64.b64decode(val))[0]


def crc64_int_from_b64(val: str) -> int:
    return struct.unpack("!Q", base64.b64decode(val))[0]


def crc32_b64_from_int(val: int) -> str:
    return base64.b64encode(struct.pack("!I", val & 0xFFFFFFFF)).decode("ascii")


def crc64_b64_from_int(val: int) -> str:
    return base64.b64encode(struct.pack("!Q", val & 0xFFFFFFFFFFFFFFFF)).decode("ascii")


# ---------------------------------------------------------------------------
# Naming, Validation, and Secret Redaction
# ---------------------------------------------------------------------------

_LOWER_ALNUM_HYPHEN_RE = re.compile(r"^[a-z0-9-]+$")
_DIR_BUCKET_RE = re.compile(r"^([a-z0-9](?:[a-z0-9-]{0,60}[a-z0-9])?)--([a-z0-9](?:[a-z0-9-]{1,60}[a-z0-9]))--x-s3$")
_AP_ALIAS_RE = re.compile(r"^([a-z0-9](?:[a-z0-9-]{0,60}[a-z0-9])?)--([a-z0-9](?:[a-z0-9-]{1,60}[a-z0-9]))--xa-s3$")
_RESERVED_PREFIXES = ("xn--", "sthree-", "amzn-s3-demo-")

# Valid HTTP rejection status codes for unsupported / unclassified / negative probes.
# Strictly excludes 500, 502, 503, 504 server failures.
VALID_REJECTION_STATUSES: frozenset[int] = frozenset({400, 403, 404, 405, 409, 412, 501})
UNSUPPORTED_REJECTION_STATUSES: frozenset[int] = frozenset({400, 403, 404, 405, 501})
FORBIDDEN_REJECTION_ERROR_CODES: frozenset[str] = frozenset({"SignatureDoesNotMatch"})
MIN_MPU_NON_FINAL_PART_BYTES = 5 * 1024 * 1024


def format_directory_bucket_name(base: str, az_id: str) -> str:
    cleaned = re.sub(r"[^a-z0-9-]", "-", base.lower()).strip("-")
    suffix = f"--{az_id.lower()}--x-s3"
    max_base = 63 - len(suffix)
    cleaned = cleaned[:max_base].rstrip("-")
    if not cleaned:
        cleaned = "b"
    return f"{cleaned}{suffix}"


def unique_directory_bucket(prefix: str, az_id: str) -> str:
    tok = secrets.token_hex(4)
    cleaned = re.sub(r"[^a-z0-9-]", "-", prefix.lower()).strip("-")
    suffix = f"-{tok}--{az_id.lower()}--x-s3"
    max_prefix = 63 - len(suffix)
    head = cleaned[:max_prefix].rstrip("-") or "exp"
    return f"{head}{suffix}"


def format_access_point_name(base: str, az_id: str) -> str:
    cleaned = re.sub(r"[^a-z0-9-]", "-", base.lower()).strip("-")
    suffix = f"--{az_id.lower()}--xa-s3"
    max_base = 63 - len(suffix)
    cleaned = cleaned[:max_base].rstrip("-") or "ap"
    return f"{cleaned}{suffix}"


def _starts_and_ends_lower_alnum(s: str) -> bool:
    return bool(s) and (s[0].isascii() and (s[0].islower() or s[0].isdigit())) and (
        s[-1].isascii() and (s[-1].islower() or s[-1].isdigit())
    )


def validate_directory_bucket_name(name: str) -> tuple[bool, str]:
    """Validate directory bucket name against crates/s3express/src/naming.rs rules."""
    if not (3 <= len(name) <= 63):
        return False, f"length {len(name)} outside 3..63"
    if not _LOWER_ALNUM_HYPHEN_RE.match(name):
        return False, "must contain only lowercase letters, numbers, and hyphens"
    if not _starts_and_ends_lower_alnum(name):
        return False, "must begin and end with lowercase alphanumeric character"
    if any(name.startswith(p) for p in _RESERVED_PREFIXES):
        return False, "uses reserved S3 bucket prefix"
    if not name.endswith("--x-s3"):
        return False, "must end with '--<az-id>--x-s3'"
    without_suffix = name[: -len("--x-s3")]
    if "--" not in without_suffix:
        return False, "must follow '<base>--<az-id>--x-s3'"
    base, az_id = without_suffix.rsplit("--", 1)
    if not base or not az_id:
        return False, "base name and AZ ID must be non-empty"
    if "--" in base or "--" in az_id:
        return False, "base name and AZ ID must not contain '--'"
    if not _starts_and_ends_lower_alnum(base) or not _starts_and_ends_lower_alnum(az_id):
        return False, "base name and AZ ID must start and end with lowercase alphanumeric characters"
    if len(az_id) < 3:
        return False, "AZ ID is too short (<3 chars)"
    if not _DIR_BUCKET_RE.match(name):
        return False, "must match <base>--<az-id>--x-s3"
    return True, "ok"


def validate_access_point_alias(name: str) -> tuple[bool, str]:
    """Validate directory bucket access point alias against crates/s3express/src/naming.rs rules."""
    if not (3 <= len(name) <= 63):
        return False, f"length {len(name)} outside 3..63"
    if not _LOWER_ALNUM_HYPHEN_RE.match(name):
        return False, "must contain only lowercase letters, numbers, and hyphens"
    if not _starts_and_ends_lower_alnum(name):
        return False, "must begin and end with lowercase alphanumeric character"
    if any(name.startswith(p) for p in _RESERVED_PREFIXES):
        return False, "uses reserved S3 prefix"
    if not name.endswith("--xa-s3"):
        return False, "must end with '--<az-id>--xa-s3'"
    without_suffix = name[: -len("--xa-s3")]
    if "--" not in without_suffix:
        return False, "must follow '<base>--<az-id>--xa-s3'"
    base, az_id = without_suffix.rsplit("--", 1)
    if not base or not az_id:
        return False, "base name and AZ ID must be non-empty"
    if "--" in base or "--" in az_id:
        return False, "base name and AZ ID must not contain '--'"
    if not _starts_and_ends_lower_alnum(base) or not _starts_and_ends_lower_alnum(az_id):
        return False, "base name and AZ ID must start and end with lowercase alphanumeric characters"
    if len(az_id) < 3:
        return False, "AZ ID is too short (<3 chars)"
    if not _AP_ALIAS_RE.match(name):
        return False, "must match <base>--<az-id>--xa-s3"
    return True, "ok"


def directory_bucket_arn(bucket: str, region: str = DEFAULT_REGION, account_id: str = DEFAULT_ACCOUNT_ID) -> str:
    return f"arn:aws:s3express:{region}:{account_id}:bucket/{bucket}"


def access_point_arn(ap_name: str, region: str = DEFAULT_REGION, account_id: str = DEFAULT_ACCOUNT_ID) -> str:
    return f"arn:aws:s3express:{region}:{account_id}:accesspoint/{ap_name}"


_REDACT_PATTERNS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"(?i)(\?[^\s\"'<>]*X-Amz-Signature=[^\s\"'<>]+)"), r"?<REDACTED_PRESIGNED_QUERY>"),
    (re.compile(r"(?i)(Authorization\s*:\s*AWS4-HMAC-SHA256[^\r\n]*)"), r"Authorization: <REDACTED>"),
    (re.compile(r"(?i)(x-amz-s3session-token\s*[:=]\s*)([^\s&;,\"'<>]+)"), r"\1<REDACTED>"),
    (re.compile(r"(?i)(x-amz-security-token\s*[:=]\s*)([^\s&;,\"'<>]+)"), r"\1<REDACTED>"),
    (re.compile(r"(?i)(X-Amz-Credential=)([^\s&;,\"'<>]+)"), r"\1<REDACTED>"),
    (re.compile(r"(?i)(X-Amz-Signature=)([0-9a-fA-F]+)"), r"\1<REDACTED>"),
    (re.compile(r"(?i)(Signature=)([0-9a-fA-F]+)"), r"\1<REDACTED>"),
    (re.compile(r"(<SecretAccessKey>)([^<]+)(</SecretAccessKey>)"), r"\1<REDACTED>\3"),
    (re.compile(r"(<SessionToken>)([^<]+)(</SessionToken>)"), r"\1<REDACTED>\3"),
    (re.compile(r"\bASIAX[0-9A-Fa-f]{16,}\b"), "<REDACTED_EXPRESS_AK>"),
    (re.compile(r"\bv1\.[A-Za-z0-9_-]{16,}\b"), "<REDACTED_SEALED_TOKEN>"),
    (re.compile(r"\b(?:EXPTOK|EXPSK)-[A-Za-z0-9_-]{8,}\b"), "<REDACTED>"),
    (
        re.compile(
            r"(?i)(\"(?:secret_?access_?key|session_?token|secret_?key|x-amz-s3session-token)\"\s*:\s*\")([^\"]+)(\")"
        ),
        r"\1<REDACTED>\3",
    ),
)

_SENSITIVE_LEAK_DETECTORS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("rustfs_express_ak", re.compile(r"\bASIAX[0-9A-Fa-f]{20}\b")),
    ("sealed_session_token", re.compile(r"\bv1\.[A-Za-z0-9_-]{16,}\b")),
    ("fixture_token", re.compile(r"\b(?:EXPTOK|EXPSK)-[A-Za-z0-9_-]{8,}\b")),
    ("session_header", re.compile(r"(?i)x-amz-s3session-token\s*[:=]\s*(?!<REDACTED>)[^\s&;,\"'<>]+")),
    ("presigned_sig", re.compile(r"(?i)X-Amz-Signature=(?!<REDACTED>)[0-9a-f]{16,}")),
    ("presigned_cred", re.compile(r"(?i)X-Amz-Credential=(?!<REDACTED>)[^\s&;,\"'<>]+")),
    ("xml_secret_key", re.compile(r"<SecretAccessKey>(?!<REDACTED>)[^<]+</SecretAccessKey>")),
    ("xml_session_token", re.compile(r"<SessionToken>(?!<REDACTED>)[^<]+</SessionToken>")),
)


def find_sensitive_leaks(text: str, extra_secrets: Sequence[str] = ()) -> list[str]:
    """Return a list of detected unredacted S3 Express credential/token/presign leaks."""
    leaks: list[str] = []
    for secret in extra_secrets:
        if secret and len(secret) >= 4 and secret in text:
            leaks.append(f"raw_secret:{secret[:6]}...")
    for label, pat in _SENSITIVE_LEAK_DETECTORS:
        if pat.search(text):
            leaks.append(label)
    return leaks


def redact_express_secrets(text: str, extra_secrets: Sequence[str] = ()) -> str:
    """Scrub session tokens, secret keys, ASIAX keys, signatures, and presigned queries from text."""
    out = text
    for secret in extra_secrets:
        if secret and len(secret) >= 4:
            out = out.replace(secret, "<REDACTED>")
    for pattern, repl in _REDACT_PATTERNS:
        out = pattern.sub(repl, out)
    return out


def redact_mapping(obj: Any, extra_secrets: Sequence[str] = ()) -> Any:
    """Recursively redact sensitive keys and token patterns inside JSON-like structures."""
    sensitive_keys = {
        "secret_key",
        "secretaccesskey",
        "secret_access_key",
        "session_token",
        "sessiontoken",
        "x-amz-s3session-token",
        "x-amz-security-token",
        "authorization",
        "presigned_url",
    }
    if isinstance(obj, str):
        return redact_express_secrets(obj, extra_secrets)
    if isinstance(obj, Mapping):
        clean: dict[str, Any] = {}
        for k, v in obj.items():
            ks = str(k)
            if ks.lower() in sensitive_keys:
                clean[ks] = "<REDACTED>"
            else:
                clean[ks] = redact_mapping(v, extra_secrets)
        return clean
    if isinstance(obj, list):
        return [redact_mapping(item, extra_secrets) for item in obj]
    if isinstance(obj, tuple):
        return [redact_mapping(item, extra_secrets) for item in obj]
    return obj


# ---------------------------------------------------------------------------
# SigV4 Express / S3 / S3Control Signers
# ---------------------------------------------------------------------------


def sign_express_headers(
    method: str,
    host: str,
    path: str,
    query_pairs: Sequence[tuple[str, str]],
    headers: Mapping[str, str],
    access_key: str,
    secret_key: str,
    *,
    region: str = DEFAULT_REGION,
    service: str = "s3express",
    payload_hash: str = UNSIGNED_PAYLOAD,
    now: datetime.datetime | None = None,
    amz_date_override: str | None = None,
    s3_session_token: str | None = None,
    sts_security_token: str | None = None,
) -> dict[str, str]:
    """Compute AWS SigV4 signed headers for S3 Express, S3 Control, or general S3.

    Unlike standard STS signing, Express session credentials carry
    ``x-amz-s3session-token`` and MUST NOT silently attach ``x-amz-security-token``.
    """
    dt = now or datetime.datetime.now(datetime.timezone.utc)
    amz_date = amz_date_override or dt.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = amz_date[:8] if len(amz_date) >= 8 and amz_date[:8].isdigit() else dt.strftime("%Y%m%d")

    canonical_map: dict[str, str] = {"host": host, "x-amz-date": amz_date}
    if service in ("s3", "s3express", "s3control"):
        canonical_map["x-amz-content-sha256"] = payload_hash
    if s3_session_token is not None:
        canonical_map["x-amz-s3session-token"] = s3_session_token
    if sts_security_token is not None:
        canonical_map["x-amz-security-token"] = sts_security_token

    for key, val in headers.items():
        low = key.lower().strip()
        if low == "authorization":
            continue
        canonical_map[low] = " ".join(str(val).split())

    signed_keys = sorted(canonical_map)
    canonical_headers = "".join(f"{k}:{canonical_map[k]}\n" for k in signed_keys)
    signed_headers = ";".join(signed_keys)
    canonical_uri = uri_encode(path or "/", encode_slash=False)
    canonical_query = canonical_query_string(query_pairs)
    canonical_request = "\n".join(
        [
            method.upper(),
            canonical_uri,
            canonical_query,
            canonical_headers,
            signed_headers,
            payload_hash,
        ]
    )
    scope = f"{date_stamp}/{region}/{service}/aws4_request"
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            sha256_hex(canonical_request.encode("utf-8")),
        ]
    )

    k_date = hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = hmac_sha256(k_date, region)
    k_service = hmac_sha256(k_region, service)
    k_signing = hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    out = dict(canonical_map)
    out["authorization"] = (
        f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
        f"SignedHeaders={signed_headers}, Signature={signature}"
    )
    return out


def presign_express_url(
    scheme: str,
    host: str,
    method: str,
    path: str,
    access_key: str,
    secret_key: str,
    *,
    region: str = DEFAULT_REGION,
    service: str = "s3express",
    expires: int = 300,
    query_pairs: Sequence[tuple[str, str]] = (),
    s3_session_token: str | None = None,
    sts_security_token: str | None = None,
    now: datetime.datetime | None = None,
) -> str:
    """Build a SigV4 presigned URL carrying X-Amz-S3session-Token when provided."""
    dt = now or datetime.datetime.now(datetime.timezone.utc)
    amz_date = dt.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = amz_date[:8]
    scope = f"{date_stamp}/{region}/{service}/aws4_request"

    all_params: list[tuple[str, str]] = list(query_pairs)
    all_params.extend(
        [
            ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
            ("X-Amz-Credential", f"{access_key}/{scope}"),
            ("X-Amz-Date", amz_date),
            ("X-Amz-Expires", str(expires)),
            ("X-Amz-SignedHeaders", "host"),
        ]
    )
    if s3_session_token is not None:
        all_params.append(("X-Amz-S3session-Token", s3_session_token))
    if sts_security_token is not None:
        all_params.append(("X-Amz-Security-Token", sts_security_token))

    canonical_uri = uri_encode(path or "/", encode_slash=False)
    canonical_query = canonical_query_string(all_params)
    canonical_request = "\n".join(
        [
            method.upper(),
            canonical_uri,
            canonical_query,
            f"host:{host}\n",
            "host",
            UNSIGNED_PAYLOAD,
        ]
    )
    string_to_sign = "\n".join(
        [
            "AWS4-HMAC-SHA256",
            amz_date,
            scope,
            sha256_hex(canonical_request.encode("utf-8")),
        ]
    )
    k_date = hmac_sha256(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = hmac_sha256(k_date, region)
    k_service = hmac_sha256(k_region, service)
    k_signing = hmac_sha256(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    return f"{scheme}://{host}{canonical_uri}?{canonical_query}&X-Amz-Signature={signature}"


# ---------------------------------------------------------------------------
# XML Request Builders & Response Parsers
# ---------------------------------------------------------------------------


def _xml_escape(text: str) -> str:
    return (
        text.replace("&", "&amp;")
        .replace("<", "&lt;")
        .replace(">", "&gt;")
        .replace('"', "&quot;")
        .replace("'", "&apos;")
    )


def build_create_directory_bucket_xml(
    az_id: str,
    *,
    location_type: str = "AvailabilityZone",
    bucket_type: str = "Directory",
    data_redundancy: str = "SingleAvailabilityZone",
    tags: Sequence[tuple[str, str]] | None = None,
) -> bytes:
    parts = [
        f'<CreateBucketConfiguration xmlns="{S3_XMLNS}">',
        f"  <Location><Type>{_xml_escape(location_type)}</Type><Name>{_xml_escape(az_id)}</Name></Location>",
        f"  <Bucket><DataRedundancy>{_xml_escape(data_redundancy)}</DataRedundancy><Type>{_xml_escape(bucket_type)}</Type></Bucket>",
    ]
    if tags:
        parts.append("  <Tags>")
        for k, v in tags:
            parts.append(f"    <Tag><Key>{_xml_escape(k)}</Key><Value>{_xml_escape(v)}</Value></Tag>")
        parts.append("  </Tags>")
    parts.append("</CreateBucketConfiguration>")
    return "\n".join(parts).encode("utf-8")


@dataclass
class SessionCredentials:
    access_key_id: str
    secret_access_key: str
    session_token: str
    expiration: str
    server_side_encryption: str | None = None
    sse_kms_key_id: str | None = None
    bucket_key_enabled: bool | None = None

    def expiration_dt(self) -> datetime.datetime:
        raw = self.expiration.strip()
        if raw.endswith("Z"):
            raw = raw[:-1] + "+00:00"
        return datetime.datetime.fromisoformat(raw)

    def ttl_seconds(self, now: datetime.datetime | None = None) -> float:
        ref = now or datetime.datetime.now(datetime.timezone.utc)
        return (self.expiration_dt() - ref).total_seconds()


def parse_create_session_xml(body: bytes, headers: Mapping[str, str] | None = None) -> SessionCredentials:
    root = ET.fromstring(body)
    ak = xml_find_text(root, "AccessKeyId") or ""
    sk = xml_find_text(root, "SecretAccessKey") or ""
    tok = xml_find_text(root, "SessionToken") or ""
    exp = xml_find_text(root, "Expiration") or ""
    if not (ak and sk and tok and exp):
        raise CaseFailed("CreateSession response missing one of the 4 required credential fields")
    hdrs = {k.lower(): v for k, v in (headers or {}).items()}
    bke_raw = hdrs.get("x-amz-server-side-encryption-bucket-key-enabled")
    bke = None if bke_raw is None else (bke_raw.lower() == "true")
    return SessionCredentials(
        access_key_id=ak,
        secret_access_key=sk,
        session_token=tok,
        expiration=exp,
        server_side_encryption=hdrs.get("x-amz-server-side-encryption"),
        sse_kms_key_id=hdrs.get("x-amz-server-side-encryption-aws-kms-key-id"),
        bucket_key_enabled=bke,
    )


def parse_list_directory_buckets_xml(body: bytes) -> tuple[list[dict[str, str]], str | None]:
    root = ET.fromstring(body)
    buckets: list[dict[str, str]] = []
    for elem in xml_find_all(root, "Bucket"):
        name = xml_find_text(elem, "Name") or ""
        created = xml_find_text(elem, "CreationDate") or ""
        if name:
            buckets.append({"Name": name, "CreationDate": created})
    cont = xml_find_text(root, "ContinuationToken")
    return buckets, cont or None


def build_delete_objects_xml(
    objects: Sequence[Mapping[str, Any]],
    *,
    quiet: bool = False,
) -> bytes:
    lines = [f'<Delete xmlns="{S3_XMLNS}">']
    for item in objects:
        lines.append("  <Object>")
        lines.append(f"    <Key>{_xml_escape(str(item['Key']))}</Key>")
        if item.get("ETag") is not None:
            lines.append(f"    <ETag>{_xml_escape(str(item['ETag']))}</ETag>")
        if item.get("LastModifiedTime") is not None:
            lines.append(f"    <LastModifiedTime>{_xml_escape(str(item['LastModifiedTime']))}</LastModifiedTime>")
        if item.get("Size") is not None:
            lines.append(f"    <Size>{int(item['Size'])}</Size>")
        lines.append("  </Object>")
    if quiet:
        lines.append("  <Quiet>true</Quiet>")
    lines.append("</Delete>")
    return "\n".join(lines).encode("utf-8")


def parse_delete_objects_xml(body: bytes) -> tuple[list[dict[str, str]], list[dict[str, str]]]:
    root = ET.fromstring(body)
    deleted: list[dict[str, str]] = []
    errors: list[dict[str, str]] = []
    for elem in xml_find_all(root, "Deleted"):
        deleted.append({"Key": xml_find_text(elem, "Key") or ""})
    for elem in xml_find_all(root, "Error"):
        errors.append(
            {
                "Key": xml_find_text(elem, "Key") or "",
                "Code": xml_find_text(elem, "Code") or "",
                "Message": xml_find_text(elem, "Message") or "",
            }
        )
    return deleted, errors


def build_complete_mpu_xml(parts: Sequence[tuple[int, str]]) -> bytes:
    lines = [f'<CompleteMultipartUpload xmlns="{S3_XMLNS}">']
    for part_no, etag in parts:
        lines.append(f"  <Part><PartNumber>{int(part_no)}</PartNumber><ETag>{_xml_escape(etag)}</ETag></Part>")
    lines.append("</CompleteMultipartUpload>")
    return "\n".join(lines).encode("utf-8")


def parse_complete_mpu_xml(body: bytes) -> dict[str, str | None]:
    """Parse CompleteMultipartUpload response, surfacing HTTP 200 embedded <Error> blocks."""
    root = ET.fromstring(body)
    root_tag = root.tag.rsplit("}", 1)[-1]
    if root_tag == "Error":
        return {
            "error_code": xml_find_text(root, "Code") or "InternalError",
            "error_message": xml_find_text(root, "Message") or "",
            "etag": None,
            "location": None,
        }
    return {
        "error_code": None,
        "error_message": None,
        "etag": xml_find_text(root, "ETag"),
        "location": xml_find_text(root, "Location"),
        "bucket": xml_find_text(root, "Bucket"),
        "key": xml_find_text(root, "Key"),
        "checksum_crc32": xml_find_text(root, "ChecksumCRC32"),
        "checksum_crc32c": xml_find_text(root, "ChecksumCRC32C"),
        "checksum_crc64nvme": xml_find_text(root, "ChecksumCRC64NVME"),
    }


def build_bucket_encryption_xml(
    algorithm: str = "AES256",
    *,
    kms_key_id: str | None = None,
    bucket_key_enabled: bool = True,
) -> bytes:
    kms_tag = f"<KMSMasterKeyID>{_xml_escape(kms_key_id)}</KMSMasterKeyID>" if kms_key_id else ""
    bke_tag = f"<BucketKeyEnabled>{'true' if bucket_key_enabled else 'false'}</BucketKeyEnabled>"
    return (
        f'<ServerSideEncryptionConfiguration xmlns="{S3_XMLNS}">'
        "<Rule><ApplyServerSideEncryptionByDefault>"
        f"<SSEAlgorithm>{_xml_escape(algorithm)}</SSEAlgorithm>{kms_tag}"
        f"</ApplyServerSideEncryptionByDefault>{bke_tag}</Rule>"
        "</ServerSideEncryptionConfiguration>"
    ).encode("utf-8")


def build_directory_lifecycle_xml(
    rule_id: str = "expire-and-abort",
    *,
    prefix: str = "logs/",
    expiration_days: int | None = 7,
    abort_mpu_days: int | None = 1,
    include_transition: bool = False,
    include_tag_filter: bool = False,
    include_noncurrent: bool = False,
) -> bytes:
    if include_tag_filter:
        filt = f"<Filter><Tag><Key>env</Key><Value>prod</Value></Tag></Filter>"
    else:
        filt = f"<Filter><Prefix>{_xml_escape(prefix)}</Prefix></Filter>"
    actions: list[str] = []
    if expiration_days is not None:
        actions.append(f"<Expiration><Days>{int(expiration_days)}</Days></Expiration>")
    if abort_mpu_days is not None:
        actions.append(f"<AbortIncompleteMultipartUpload><DaysAfterInitiation>{int(abort_mpu_days)}</DaysAfterInitiation></AbortIncompleteMultipartUpload>")
    if include_transition:
        actions.append("<Transition><Days>30</Days><StorageClass>GLACIER</StorageClass></Transition>")
    if include_noncurrent:
        actions.append("<NoncurrentVersionExpiration><NoncurrentDays>10</NoncurrentDays></NoncurrentVersionExpiration>")
    return (
        f'<LifecycleConfiguration xmlns="{S3_XMLNS}">'
        f"<Rule><ID>{_xml_escape(rule_id)}</ID>{filt}<Status>Enabled</Status>{''.join(actions)}</Rule>"
        "</LifecycleConfiguration>"
    ).encode("utf-8")


def build_inventory_xml(config_id: str, dest_bucket_arn: str, *, prefix: str = "inv/") -> bytes:
    return (
        f'<InventoryConfiguration xmlns="{S3_XMLNS}">'
        f"<Id>{_xml_escape(config_id)}</Id>"
        "<IsEnabled>true</IsEnabled>"
        f"<Destination><S3BucketDestination><Bucket>{_xml_escape(dest_bucket_arn)}</Bucket>"
        f"<Format>CSV</Format><Prefix>{_xml_escape(prefix)}</Prefix></S3BucketDestination></Destination>"
        "<Schedule><Frequency>Daily</Frequency></Schedule>"
        "<IncludedObjectVersions>Current</IncludedObjectVersions>"
        "</InventoryConfiguration>"
    ).encode("utf-8")


def build_metrics_xml(config_id: str, *, prefix: str = "data/") -> bytes:
    return (
        f'<MetricsConfiguration xmlns="{S3_XMLNS}">'
        f"<Id>{_xml_escape(config_id)}</Id>"
        f"<Filter><Prefix>{_xml_escape(prefix)}</Prefix></Filter>"
        "</MetricsConfiguration>"
    ).encode("utf-8")


def build_create_access_point_xml(
    bucket: str,
    *,
    prefixes: Sequence[str] | None = None,
    permissions: Sequence[str] | None = None,
    vpc_id: str | None = None,
    scope_xmlns: str | None = None,
) -> bytes:
    parts = [
        f'<CreateAccessPointRequest xmlns="{S3CONTROL_XMLNS}">',
        f"  <Bucket>{_xml_escape(bucket)}</Bucket>",
    ]
    if vpc_id:
        parts.append(f"  <VpcConfiguration><VpcId>{_xml_escape(vpc_id)}</VpcId></VpcConfiguration>")
    if prefixes is not None or permissions is not None:
        scope_open = f'  <Scope xmlns="{_xml_escape(scope_xmlns)}">' if scope_xmlns else "  <Scope>"
        parts.append(scope_open)
        if prefixes:
            parts.append("    <Prefixes>" + "".join(f"<Prefix>{_xml_escape(p)}</Prefix>" for p in prefixes) + "</Prefixes>")
        if permissions:
            parts.append("    <Permissions>" + "".join(f"<Permission>{_xml_escape(p)}</Permission>" for p in permissions) + "</Permissions>")
        parts.append("  </Scope>")
    parts.append("</CreateAccessPointRequest>")
    return "\n".join(parts).encode("utf-8")


def build_access_point_scope_xml(
    *,
    prefixes: Sequence[str] = (),
    permissions: Sequence[str] = ("GetObject", "PutObject"),
) -> bytes:
    parts = [f'<PutAccessPointScopeRequest xmlns="{S3CONTROL_XMLNS}"><Scope>']
    if prefixes:
        parts.append("<Prefixes>" + "".join(f"<Prefix>{_xml_escape(p)}</Prefix>" for p in prefixes) + "</Prefixes>")
    if permissions:
        parts.append("<Permissions>" + "".join(f"<Permission>{_xml_escape(p)}</Permission>" for p in permissions) + "</Permissions>")
    parts.append("</Scope></PutAccessPointScopeRequest>")
    return "".join(parts).encode("utf-8")


def build_access_point_policy_xml(policy_doc: Mapping[str, Any] | str) -> bytes:
    policy_str = policy_doc if isinstance(policy_doc, str) else json.dumps(policy_doc)
    return (
        f'<PutAccessPointPolicyRequest xmlns="{S3CONTROL_XMLNS}">'
        f"<Policy>{_xml_escape(policy_str)}</Policy>"
        "</PutAccessPointPolicyRequest>"
    ).encode("utf-8")


def build_tag_resource_xml(tags: Sequence[tuple[str, str]]) -> bytes:
    items = "".join(f"<Tag><Key>{_xml_escape(k)}</Key><Value>{_xml_escape(v)}</Value></Tag>" for k, v in tags)
    return f'<TagResourceRequest xmlns="{S3CONTROL_XMLNS}"><Tags>{items}</Tags></TagResourceRequest>'.encode("utf-8")


def parse_list_tags_xml(body: bytes) -> dict[str, str]:
    root = ET.fromstring(body)
    tags: dict[str, str] = {}
    for elem in xml_find_all(root, "Tag"):
        k = xml_find_text(elem, "Key")
        v = xml_find_text(elem, "Value")
        if k is not None:
            tags[k] = v or ""
    return tags


def parse_list_objects_v2_xml(body: bytes) -> dict[str, Any]:
    root = ET.fromstring(body)
    keys: list[str] = []
    contents: list[dict[str, Any]] = []
    for elem in xml_find_all(root, "Contents"):
        key = xml_find_text(elem, "Key") or ""
        keys.append(key)
        contents.append(
            {
                "Key": key,
                "Size": int(xml_find_text(elem, "Size") or "0"),
                "ETag": xml_find_text(elem, "ETag") or "",
                "StorageClass": xml_find_text(elem, "StorageClass") or "",
            }
        )
    common_prefixes = [
        xml_find_text(elem, "Prefix") or "" for elem in xml_find_all(root, "CommonPrefixes")
    ]
    return {
        "Keys": keys,
        "Contents": contents,
        "CommonPrefixes": common_prefixes,
        "IsTruncated": (xml_find_text(root, "IsTruncated") or "false").lower() == "true",
        "NextContinuationToken": xml_find_text(root, "NextContinuationToken"),
        "KeyCount": int(xml_find_text(root, "KeyCount") or str(len(keys))),
    }


def parse_list_access_points_xml(body: bytes) -> tuple[list[dict[str, str]], str | None]:
    root = ET.fromstring(body)
    aps: list[dict[str, str]] = []
    for elem in xml_find_all(root, "AccessPoint"):
        aps.append(
            {
                "Name": xml_find_text(elem, "Name") or "",
                "Bucket": xml_find_text(elem, "Bucket") or "",
                "Alias": xml_find_text(elem, "Alias") or "",
                "AccessPointArn": xml_find_text(elem, "AccessPointArn") or "",
            }
        )
    return aps, xml_find_text(root, "NextToken") or None


def format_http_date(dt: datetime.datetime) -> str:
    return email.utils.format_datetime(dt.astimezone(datetime.timezone.utc), usegmt=True)


# ---------------------------------------------------------------------------
# Express Config, Addressing, and HTTP Client
# ---------------------------------------------------------------------------


@dataclass
class ExpressConfig:
    endpoint: str
    access_key: str = "rustfsadmin"
    secret_key: str = "rustfsadmin"
    region: str = DEFAULT_REGION
    az_id: str = DEFAULT_AZ_ID
    alt_az_id: str = DEFAULT_ALT_AZ_ID
    express_domain: str = DEFAULT_EXPRESS_DOMAIN
    addressing: str = "host-header"  # host-header | dns
    account_id: str = DEFAULT_ACCOUNT_ID
    peer_endpoints: tuple[str, ...] = ()
    secondary_access_key: str = ""
    secondary_secret_key: str = ""
    kms_key_id: str = ""
    kms_key_id_alt: str = ""
    timeout: float = 30.0
    insecure: bool = False
    ca_file: str | None = None

    @classmethod
    def from_env(cls) -> "ExpressConfig":
        endpoint = os.environ.get("RUSTFS_ENDPOINT", "").strip()
        raw_peers = os.environ.get("RUSTFS_ENDPOINTS", "").strip()
        peers = tuple(p.strip().rstrip("/") for p in raw_peers.split(",") if p.strip())
        if not endpoint and peers:
            endpoint = peers[0]
        return cls(
            endpoint=endpoint.rstrip("/"),
            access_key=os.environ.get("RUSTFS_ACCESS_KEY", "rustfsadmin"),
            secret_key=os.environ.get("RUSTFS_SECRET_KEY", "rustfsadmin"),
            region=os.environ.get("RUSTFS_REGION", DEFAULT_REGION),
            az_id=os.environ.get("RUSTFS_AZ_ID", DEFAULT_AZ_ID),
            alt_az_id=os.environ.get("RUSTFS_ALT_AZ_ID", DEFAULT_ALT_AZ_ID),
            express_domain=os.environ.get("RUSTFS_EXPRESS_DOMAIN", DEFAULT_EXPRESS_DOMAIN),
            addressing=os.environ.get("RUSTFS_EXPRESS_ADDRESSING", "host-header").strip().lower(),
            account_id=os.environ.get("RUSTFS_ACCOUNT_ID", DEFAULT_ACCOUNT_ID),
            peer_endpoints=peers,
            secondary_access_key=os.environ.get("RUSTFS_SECONDARY_ACCESS_KEY", ""),
            secondary_secret_key=os.environ.get("RUSTFS_SECONDARY_SECRET_KEY", ""),
            kms_key_id=os.environ.get("RUSTFS_KMS_KEY_ID", ""),
            kms_key_id_alt=os.environ.get("RUSTFS_KMS_KEY_ID_ALT", ""),
            timeout=float(os.environ.get("RUSTFS_TIMEOUT", "30")),
            insecure=os.environ.get("RUSTFS_TLS_INSECURE", "0") == "1",
            ca_file=os.environ.get("RUSTFS_CA_BUNDLE") or None,
        )

    def regional_control_host(self, *, region: str | None = None) -> str:
        reg = region or self.region
        return f"s3express-control.{reg}.{self.express_domain}"

    def zonal_bucket_host(self, bucket: str, *, az_id: str | None = None, region: str | None = None) -> str:
        az = az_id or self.az_id
        reg = region or self.region
        return f"{bucket}.s3express-{az}.{reg}.{self.express_domain}"

    def access_point_host(self, ap_alias: str, *, az_id: str | None = None, region: str | None = None) -> str:
        az = az_id or self.az_id
        reg = region or self.region
        return f"{ap_alias}.s3express-{az}.{reg}.{self.express_domain}"

    def general_s3_host(self) -> str:
        parsed = urllib.parse.urlsplit(self.endpoint)
        return parsed.netloc


@dataclass
class EvidenceRecord:
    suite: str
    scenario_id: str
    operation: str
    endpoint_class: str
    bucket_type: str
    signing_service: str
    credential_class: str
    expected_status: str
    actual_status: int
    error_code: str | None
    detail: str = ""

    def to_redacted_dict(self, extra_secrets: Sequence[str] = ()) -> dict[str, Any]:
        return redact_mapping(
            {
                "suite": self.suite,
                "scenario_id": self.scenario_id,
                "operation": self.operation,
                "endpoint_class": self.endpoint_class,
                "bucket_type": self.bucket_type,
                "signing_service": self.signing_service,
                "credential_class": self.credential_class,
                "expected_status": self.expected_status,
                "actual_status": self.actual_status,
                "error_code": self.error_code,
                "detail": self.detail,
            },
            extra_secrets=extra_secrets,
        )


class ExpressClient:
    """HTTP/1.1 S3 Express + S3 Control + General S3 client with dual addressing support."""

    def __init__(self, config: ExpressConfig, *, endpoint_override: str | None = None) -> None:
        self.config = config
        self.endpoint = (endpoint_override or config.endpoint).rstrip("/")
        self._parsed = urllib.parse.urlsplit(self.endpoint)
        if self._parsed.scheme not in ("http", "https") or not self._parsed.hostname:
            raise ValueError(f"invalid endpoint URL: {self.endpoint!r}")
        self.evidence: list[EvidenceRecord] = []

    def clone_for_endpoint(self, endpoint_url: str) -> "ExpressClient":
        return ExpressClient(self.config, endpoint_override=endpoint_url)

    def with_credentials(self, access_key: str, secret_key: str) -> "ExpressClient":
        cfg = ExpressConfig(
            endpoint=self.endpoint,
            access_key=access_key,
            secret_key=secret_key,
            region=self.config.region,
            az_id=self.config.az_id,
            alt_az_id=self.config.alt_az_id,
            express_domain=self.config.express_domain,
            addressing=self.config.addressing,
            account_id=self.config.account_id,
            peer_endpoints=self.config.peer_endpoints,
            kms_key_id=self.config.kms_key_id,
            kms_key_id_alt=self.config.kms_key_id_alt,
            timeout=self.config.timeout,
            insecure=self.config.insecure,
            ca_file=self.config.ca_file,
        )
        return ExpressClient(cfg, endpoint_override=self.endpoint)

    def _connect(self, target_host: str, timeout: float | None = None) -> http.client.HTTPConnection:
        eff_timeout = timeout if timeout is not None else self.config.timeout
        if self.config.addressing == "dns":
            connect_host = target_host.split(":", 1)[0]
            port_part = target_host.split(":", 1)[1] if ":" in target_host else ""
            connect_port = int(port_part) if port_part else (443 if self._parsed.scheme == "https" else 80)
        else:
            connect_host = self._parsed.hostname or "127.0.0.1"
            connect_port = self._parsed.port or (443 if self._parsed.scheme == "https" else 80)

        if self._parsed.scheme == "https":
            if self.config.insecure:
                ctx = ssl._create_unverified_context()
            elif self.config.ca_file:
                ctx = ssl.create_default_context(cafile=self.config.ca_file)
            else:
                ctx = ssl.create_default_context()
            return http.client.HTTPSConnection(connect_host, connect_port, timeout=eff_timeout, context=ctx)
        return http.client.HTTPConnection(connect_host, connect_port, timeout=eff_timeout)

    def raw_request(
        self,
        method: str,
        path: str,
        *,
        host: str,
        query: Mapping[str, str] | Sequence[tuple[str, str]] | str | None = None,
        headers: Mapping[str, str] | None = None,
        body: bytes = b"",
        service: str = "s3express",
        region: str | None = None,
        access_key: str | None = None,
        secret_key: str | None = None,
        s3_session_token: str | None = None,
        sts_security_token: str | None = None,
        sign: bool = True,
        payload_hash: str | None = None,
        timeout: float | None = None,
        extra_raw_headers: Sequence[tuple[str, str]] | None = None,
    ) -> Response:
        raw_path, _, embedded_q = path.partition("?")
        pairs: list[tuple[str, str]] = parse_query_pairs(embedded_q)
        if isinstance(query, str):
            pairs.extend(parse_query_pairs(query))
        elif isinstance(query, Mapping):
            pairs.extend((str(k), str(v)) for k, v in query.items())
        elif query is not None:
            pairs.extend((str(k), str(v)) for k, v in query)

        req_headers = {str(k): str(v) for k, v in (headers or {}).items()}
        ak = access_key if access_key is not None else self.config.access_key
        sk = secret_key if secret_key is not None else self.config.secret_key
        reg = region or self.config.region

        if sign:
            eff_hash = payload_hash if payload_hash is not None else sha256_hex(body)
            send_headers = sign_express_headers(
                method,
                host,
                raw_path,
                pairs,
                req_headers,
                ak,
                sk,
                region=reg,
                service=service,
                payload_hash=eff_hash,
                s3_session_token=s3_session_token,
                sts_security_token=sts_security_token,
            )
        else:
            send_headers = {"host": host}
            send_headers.update({k.lower(): v for k, v in req_headers.items()})

        if body or method.upper() in ("PUT", "POST"):
            send_headers.setdefault("content-length", str(len(body)))

        encoded_path = uri_encode(raw_path or "/", encode_slash=False)
        query_str = canonical_query_string(pairs)
        wire_target = f"{encoded_path}?{query_str}" if query_str else encoded_path

        t0 = time.monotonic()
        conn = self._connect(host, timeout=timeout)
        try:
            conn.putrequest(method.upper(), wire_target, skip_host=True, skip_accept_encoding=True)
            for hk, hv in send_headers.items():
                conn.putheader(hk, hv)
            if extra_raw_headers:
                for hk, hv in extra_raw_headers:
                    conn.putheader(hk, hv)
            conn.endheaders(body if body else None)
            resp = conn.getresponse()
            resp_body = b"" if method.upper() == "HEAD" else resp.read()
            raw_hdrs = list(resp.getheaders())
            hdr_map = {k.lower(): v for k, v in raw_hdrs}
            return Response(
                status=resp.status,
                reason=resp.reason,
                headers=hdr_map,
                raw_headers=raw_hdrs,
                body=resp_body,
                elapsed_ms=(time.monotonic() - t0) * 1000.0,
            )
        except OSError as exc:
            raise EndpointUnavailable(f"{method} {host}{wire_target} failed: {exc}") from exc
        finally:
            conn.close()

    # -- Regional Control Plane Helpers --

    def create_directory_bucket(
        self,
        bucket: str,
        *,
        az_id: str | None = None,
        tags: Sequence[tuple[str, str]] | None = None,
        location_type: str = "AvailabilityZone",
        bucket_type: str = "Directory",
        data_redundancy: str = "SingleAvailabilityZone",
        host_override: str | None = None,
        region_override: str | None = None,
        extra_headers: Mapping[str, str] | None = None,
    ) -> Response:
        body = build_create_directory_bucket_xml(
            az_id or self.config.az_id,
            location_type=location_type,
            bucket_type=bucket_type,
            data_redundancy=data_redundancy,
            tags=tags,
        )
        hdrs = {"Content-Type": "application/xml"}
        if extra_headers:
            hdrs.update(extra_headers)
        return self.raw_request(
            "PUT",
            f"/{bucket}",
            host=host_override or self.config.regional_control_host(region=region_override),
            headers=hdrs,
            body=body,
            service="s3express",
            region=region_override,
        )

    def delete_directory_bucket(
        self,
        bucket: str,
        *,
        host_override: str | None = None,
        session: SessionCredentials | None = None,
    ) -> Response:
        ak, sk, tok = self._zonal_creds(session)
        return self.raw_request(
            "DELETE",
            f"/{bucket}",
            host=host_override or self.config.regional_control_host(),
            service="s3express",
            access_key=ak,
            secret_key=sk,
            s3_session_token=tok,
        )

    def list_directory_buckets(
        self,
        *,
        max_directory_buckets: int | None = None,
        continuation_token: str | None = None,
        host_override: str | None = None,
        region_override: str | None = None,
        session: SessionCredentials | None = None,
    ) -> Response:
        query: list[tuple[str, str]] = []
        if max_directory_buckets is not None:
            query.append(("max-directory-buckets", str(max_directory_buckets)))
        if continuation_token is not None:
            query.append(("continuation-token", continuation_token))
        ak, sk, tok = self._zonal_creds(session)
        return self.raw_request(
            "GET",
            "/",
            host=host_override or self.config.regional_control_host(region=region_override),
            query=query,
            service="s3express",
            region=region_override,
            access_key=ak,
            secret_key=sk,
            s3_session_token=tok,
        )

    def list_general_buckets(self) -> Response:
        return self.raw_request(
            "GET",
            "/",
            host=self.config.general_s3_host(),
            service="s3",
        )

    def create_general_bucket(self, bucket: str) -> Response:
        return self.raw_request(
            "PUT",
            f"/{bucket}",
            host=self.config.general_s3_host(),
            service="s3",
        )

    def delete_general_bucket(self, bucket: str) -> Response:
        return self.raw_request(
            "DELETE",
            f"/{bucket}",
            host=self.config.general_s3_host(),
            service="s3",
        )

    def put_general_object(self, bucket: str, key: str, body: bytes, headers: Mapping[str, str] | None = None) -> Response:
        return self.raw_request(
            "PUT",
            f"/{bucket}/{key}",
            host=self.config.general_s3_host(),
            headers=headers,
            body=body,
            service="s3",
        )

    def get_general_object(self, bucket: str, key: str, headers: Mapping[str, str] | None = None) -> Response:
        return self.raw_request(
            "GET",
            f"/{bucket}/{key}",
            host=self.config.general_s3_host(),
            headers=headers,
            service="s3",
        )

    def delete_general_object(self, bucket: str, key: str) -> Response:
        return self.raw_request(
            "DELETE",
            f"/{bucket}/{key}",
            host=self.config.general_s3_host(),
            service="s3",
        )

    # -- Bucket Configuration Regional Ops --

    def put_bucket_policy(
        self,
        bucket: str,
        policy: Mapping[str, Any] | str,
        *,
        session: SessionCredentials | None = None,
    ) -> Response:
        raw = policy.encode("utf-8") if isinstance(policy, str) else json.dumps(policy).encode("utf-8")
        ak, sk, tok = self._zonal_creds(session)
        return self.raw_request(
            "PUT",
            f"/{bucket}",
            host=self.config.regional_control_host(),
            query=[("policy", "")],
            headers={"Content-Type": "application/json"},
            body=raw,
            service="s3express",
            access_key=ak,
            secret_key=sk,
            s3_session_token=tok,
        )

    def get_bucket_policy(self, bucket: str) -> Response:
        return self.raw_request(
            "GET",
            f"/{bucket}",
            host=self.config.regional_control_host(),
            query=[("policy", "")],
            service="s3express",
        )

    def delete_bucket_policy(self, bucket: str) -> Response:
        return self.raw_request(
            "DELETE",
            f"/{bucket}",
            host=self.config.regional_control_host(),
            query=[("policy", "")],
            service="s3express",
        )

    def put_bucket_encryption(
        self,
        bucket: str,
        algorithm: str = "AES256",
        *,
        kms_key_id: str | None = None,
        bucket_key_enabled: bool = True,
    ) -> Response:
        body = build_bucket_encryption_xml(algorithm, kms_key_id=kms_key_id, bucket_key_enabled=bucket_key_enabled)
        return self.raw_request(
            "PUT",
            f"/{bucket}",
            host=self.config.regional_control_host(),
            query=[("encryption", "")],
            headers={"Content-Type": "application/xml"},
            body=body,
            service="s3express",
        )

    def get_bucket_encryption(
        self,
        bucket: str,
        *,
        session: SessionCredentials | None = None,
    ) -> Response:
        ak, sk, tok = self._zonal_creds(session)
        return self.raw_request(
            "GET",
            f"/{bucket}",
            host=self.config.regional_control_host(),
            query=[("encryption", "")],
            service="s3express",
            access_key=ak,
            secret_key=sk,
            s3_session_token=tok,
        )

    def delete_bucket_encryption(self, bucket: str) -> Response:
        return self.raw_request(
            "DELETE",
            f"/{bucket}",
            host=self.config.regional_control_host(),
            query=[("encryption", "")],
            service="s3express",
        )

    def put_bucket_lifecycle(self, bucket: str, xml_body: bytes) -> Response:
        md5_b64 = base64.b64encode(hashlib.md5(xml_body).digest()).decode("ascii")
        return self.raw_request(
            "PUT",
            f"/{bucket}",
            host=self.config.regional_control_host(),
            query=[("lifecycle", "")],
            headers={"Content-Type": "application/xml", "Content-MD5": md5_b64},
            body=xml_body,
            service="s3express",
        )

    def get_bucket_lifecycle(self, bucket: str) -> Response:
        return self.raw_request(
            "GET",
            f"/{bucket}",
            host=self.config.regional_control_host(),
            query=[("lifecycle", "")],
            service="s3express",
        )

    def delete_bucket_lifecycle(self, bucket: str) -> Response:
        return self.raw_request(
            "DELETE",
            f"/{bucket}",
            host=self.config.regional_control_host(),
            query=[("lifecycle", "")],
            service="s3express",
        )

    def put_bucket_inventory(self, bucket: str, config_id: str, xml_body: bytes) -> Response:
        return self.raw_request(
            "PUT",
            f"/{bucket}",
            host=self.config.regional_control_host(),
            query=[("inventory", ""), ("id", config_id)],
            headers={"Content-Type": "application/xml"},
            body=xml_body,
            service="s3express",
        )

    def get_bucket_inventory(self, bucket: str, config_id: str) -> Response:
        return self.raw_request(
            "GET",
            f"/{bucket}",
            host=self.config.regional_control_host(),
            query=[("inventory", ""), ("id", config_id)],
            service="s3express",
        )

    def list_bucket_inventory(self, bucket: str, continuation_token: str | None = None) -> Response:
        q = [("inventory", "")]
        if continuation_token:
            q.append(("continuation-token", continuation_token))
        return self.raw_request(
            "GET",
            f"/{bucket}",
            host=self.config.regional_control_host(),
            query=q,
            service="s3express",
        )

    def delete_bucket_inventory(self, bucket: str, config_id: str) -> Response:
        return self.raw_request(
            "DELETE",
            f"/{bucket}",
            host=self.config.regional_control_host(),
            query=[("inventory", ""), ("id", config_id)],
            service="s3express",
        )

    def put_bucket_metrics(self, bucket: str, config_id: str, xml_body: bytes) -> Response:
        return self.raw_request(
            "PUT",
            f"/{bucket}",
            host=self.config.regional_control_host(),
            query=[("metrics", ""), ("id", config_id)],
            headers={"Content-Type": "application/xml"},
            body=xml_body,
            service="s3express",
        )

    def get_bucket_metrics(self, bucket: str, config_id: str) -> Response:
        return self.raw_request(
            "GET",
            f"/{bucket}",
            host=self.config.regional_control_host(),
            query=[("metrics", ""), ("id", config_id)],
            service="s3express",
        )

    def list_bucket_metrics(self, bucket: str, continuation_token: str | None = None) -> Response:
        q = [("metrics", "")]
        if continuation_token:
            q.append(("continuation-token", continuation_token))
        return self.raw_request(
            "GET",
            f"/{bucket}",
            host=self.config.regional_control_host(),
            query=q,
            service="s3express",
        )

    def delete_bucket_metrics(self, bucket: str, config_id: str) -> Response:
        return self.raw_request(
            "DELETE",
            f"/{bucket}",
            host=self.config.regional_control_host(),
            query=[("metrics", ""), ("id", config_id)],
            service="s3express",
        )

    # -- Zonal Data Plane Helpers --

    def head_bucket_zonal(
        self,
        bucket: str,
        *,
        az_id: str | None = None,
        host_override: str | None = None,
    ) -> Response:
        return self.raw_request(
            "HEAD",
            "/",
            host=host_override or self.config.zonal_bucket_host(bucket, az_id=az_id),
            service="s3express",
        )

    def create_session(
        self,
        bucket: str,
        *,
        session_mode: str | None = None,
        sse_algorithm: str | None = None,
        kms_key_id: str | None = None,
        bucket_key_enabled: bool | None = None,
        az_id: str | None = None,
        host_override: str | None = None,
    ) -> Response:
        hdrs: dict[str, str] = {}
        if session_mode is not None:
            hdrs["x-amz-create-session-mode"] = session_mode
        if sse_algorithm is not None:
            hdrs["x-amz-server-side-encryption"] = sse_algorithm
        if kms_key_id is not None:
            hdrs["x-amz-server-side-encryption-aws-kms-key-id"] = kms_key_id
        if bucket_key_enabled is not None:
            hdrs["x-amz-server-side-encryption-bucket-key-enabled"] = "true" if bucket_key_enabled else "false"
        return self.raw_request(
            "GET",
            "/",
            host=host_override or self.config.zonal_bucket_host(bucket, az_id=az_id),
            query=[("session", "")],
            headers=hdrs,
            service="s3express",
        )

    def _zonal_creds(self, session: SessionCredentials | None) -> tuple[str | None, str | None, str | None]:
        if session is None:
            return None, None, None
        return session.access_key_id, session.secret_access_key, session.session_token

    def put_object(
        self,
        bucket: str,
        key: str,
        body: bytes,
        *,
        session: SessionCredentials | None = None,
        write_offset_bytes: int | None = None,
        headers: Mapping[str, str] | None = None,
        host_override: str | None = None,
    ) -> Response:
        hdrs = dict(headers or {})
        if write_offset_bytes is not None:
            hdrs["x-amz-write-offset-bytes"] = str(write_offset_bytes)
        ak, sk, tok = self._zonal_creds(session)
        return self.raw_request(
            "PUT",
            f"/{key}",
            host=host_override or self.config.zonal_bucket_host(bucket),
            headers=hdrs,
            body=body,
            service="s3express",
            access_key=ak,
            secret_key=sk,
            s3_session_token=tok,
        )

    def get_object(
        self,
        bucket: str,
        key: str,
        *,
        session: SessionCredentials | None = None,
        headers: Mapping[str, str] | None = None,
        query: Sequence[tuple[str, str]] | None = None,
        host_override: str | None = None,
    ) -> Response:
        ak, sk, tok = self._zonal_creds(session)
        return self.raw_request(
            "GET",
            f"/{key}",
            host=host_override or self.config.zonal_bucket_host(bucket),
            query=query,
            headers=headers,
            service="s3express",
            access_key=ak,
            secret_key=sk,
            s3_session_token=tok,
        )

    def head_object(
        self,
        bucket: str,
        key: str,
        *,
        session: SessionCredentials | None = None,
        headers: Mapping[str, str] | None = None,
        host_override: str | None = None,
    ) -> Response:
        ak, sk, tok = self._zonal_creds(session)
        return self.raw_request(
            "HEAD",
            f"/{key}",
            host=host_override or self.config.zonal_bucket_host(bucket),
            headers=headers,
            service="s3express",
            access_key=ak,
            secret_key=sk,
            s3_session_token=tok,
        )

    def get_object_attributes(
        self,
        bucket: str,
        key: str,
        *,
        attributes: Sequence[str] = ("ETag", "Checksum", "ObjectParts", "StorageClass", "ObjectSize"),
        session: SessionCredentials | None = None,
        headers: Mapping[str, str] | None = None,
        host_override: str | None = None,
    ) -> Response:
        hdrs = dict(headers or {})
        hdrs.setdefault("x-amz-object-attributes", ",".join(attributes))
        ak, sk, tok = self._zonal_creds(session)
        return self.raw_request(
            "GET",
            f"/{key}",
            host=host_override or self.config.zonal_bucket_host(bucket),
            query=[("attributes", "")],
            headers=hdrs,
            service="s3express",
            access_key=ak,
            secret_key=sk,
            s3_session_token=tok,
        )

    def rename_object(
        self,
        bucket: str,
        dest_key: str,
        source_key: str,
        *,
        session: SessionCredentials | None = None,
        client_token: str | None = None,
        headers: Mapping[str, str] | None = None,
        host_override: str | None = None,
    ) -> Response:
        hdrs = dict(headers or {})
        hdrs.setdefault("x-amz-rename-source", uri_encode(source_key, encode_slash=False))
        if client_token is not None:
            hdrs["x-amz-client-token"] = client_token
        ak, sk, tok = self._zonal_creds(session)
        return self.raw_request(
            "PUT",
            f"/{dest_key}",
            host=host_override or self.config.zonal_bucket_host(bucket),
            query=[("renameObject", "")],
            headers=hdrs,
            service="s3express",
            access_key=ak,
            secret_key=sk,
            s3_session_token=tok,
        )

    def list_objects_v2(
        self,
        bucket: str,
        *,
        prefix: str | None = None,
        delimiter: str | None = None,
        max_keys: int | None = None,
        continuation_token: str | None = None,
        start_after: str | None = None,
        session: SessionCredentials | None = None,
        host_override: str | None = None,
    ) -> Response:
        q: list[tuple[str, str]] = [("list-type", "2")]
        if prefix is not None:
            q.append(("prefix", prefix))
        if delimiter is not None:
            q.append(("delimiter", delimiter))
        if max_keys is not None:
            q.append(("max-keys", str(max_keys)))
        if continuation_token is not None:
            q.append(("continuation-token", continuation_token))
        if start_after is not None:
            q.append(("start-after", start_after))
        ak, sk, tok = self._zonal_creds(session)
        return self.raw_request(
            "GET",
            "/",
            host=host_override or self.config.zonal_bucket_host(bucket),
            query=q,
            service="s3express",
            access_key=ak,
            secret_key=sk,
            s3_session_token=tok,
        )

    def delete_object(
        self,
        bucket: str,
        key: str,
        *,
        session: SessionCredentials | None = None,
        if_match: str | None = None,
        if_match_size: int | None = None,
        if_match_last_modified_time: str | None = None,
        headers: Mapping[str, str] | None = None,
        host_override: str | None = None,
    ) -> Response:
        hdrs = dict(headers or {})
        if if_match is not None:
            hdrs["If-Match"] = if_match
        if if_match_size is not None:
            hdrs["x-amz-if-match-size"] = str(if_match_size)
        if if_match_last_modified_time is not None:
            hdrs["x-amz-if-match-last-modified-time"] = if_match_last_modified_time
        ak, sk, tok = self._zonal_creds(session)
        return self.raw_request(
            "DELETE",
            f"/{key}",
            host=host_override or self.config.zonal_bucket_host(bucket),
            headers=hdrs,
            service="s3express",
            access_key=ak,
            secret_key=sk,
            s3_session_token=tok,
        )

    def delete_objects(
        self,
        bucket: str,
        objects: Sequence[Mapping[str, Any]],
        *,
        quiet: bool = False,
        raw_body: bytes | None = None,
        session: SessionCredentials | None = None,
        checksum_algorithm: str = "CRC32",
        host_override: str | None = None,
    ) -> Response:
        body = raw_body if raw_body is not None else build_delete_objects_xml(objects, quiet=quiet)
        hdrs: dict[str, str] = {"Content-Type": "application/xml"}
        if checksum_algorithm == "CRC32":
            hdrs["x-amz-checksum-crc32"] = crc32_b64(body)
        elif checksum_algorithm == "MD5":
            hdrs["Content-MD5"] = base64.b64encode(hashlib.md5(body).digest()).decode("ascii")
        ak, sk, tok = self._zonal_creds(session)
        return self.raw_request(
            "POST",
            "/",
            host=host_override or self.config.zonal_bucket_host(bucket),
            query=[("delete", "")],
            headers=hdrs,
            body=body,
            service="s3express",
            access_key=ak,
            secret_key=sk,
            s3_session_token=tok,
        )

    # -- Multipart & Copy Zonal Ops --

    def create_multipart_upload(
        self,
        bucket: str,
        key: str,
        *,
        session: SessionCredentials | None = None,
        headers: Mapping[str, str] | None = None,
        host_override: str | None = None,
    ) -> Response:
        ak, sk, tok = self._zonal_creds(session)
        return self.raw_request(
            "POST",
            f"/{key}",
            host=host_override or self.config.zonal_bucket_host(bucket),
            query=[("uploads", "")],
            headers=headers,
            service="s3express",
            access_key=ak,
            secret_key=sk,
            s3_session_token=tok,
        )

    def upload_part(
        self,
        bucket: str,
        key: str,
        upload_id: str,
        part_number: int,
        body: bytes,
        *,
        session: SessionCredentials | None = None,
        headers: Mapping[str, str] | None = None,
        host_override: str | None = None,
    ) -> Response:
        ak, sk, tok = self._zonal_creds(session)
        return self.raw_request(
            "PUT",
            f"/{key}",
            host=host_override or self.config.zonal_bucket_host(bucket),
            query=[("partNumber", str(part_number)), ("uploadId", upload_id)],
            headers=headers,
            body=body,
            service="s3express",
            access_key=ak,
            secret_key=sk,
            s3_session_token=tok,
        )

    def list_parts(
        self,
        bucket: str,
        key: str,
        upload_id: str,
        *,
        session: SessionCredentials | None = None,
        host_override: str | None = None,
    ) -> Response:
        ak, sk, tok = self._zonal_creds(session)
        return self.raw_request(
            "GET",
            f"/{key}",
            host=host_override or self.config.zonal_bucket_host(bucket),
            query=[("uploadId", upload_id)],
            service="s3express",
            access_key=ak,
            secret_key=sk,
            s3_session_token=tok,
        )

    def list_multipart_uploads(
        self,
        bucket: str,
        *,
        session: SessionCredentials | None = None,
        host_override: str | None = None,
    ) -> Response:
        ak, sk, tok = self._zonal_creds(session)
        return self.raw_request(
            "GET",
            "/",
            host=host_override or self.config.zonal_bucket_host(bucket),
            query=[("uploads", "")],
            service="s3express",
            access_key=ak,
            secret_key=sk,
            s3_session_token=tok,
        )

    def complete_multipart_upload(
        self,
        bucket: str,
        key: str,
        upload_id: str,
        parts: Sequence[tuple[int, str]],
        *,
        session: SessionCredentials | None = None,
        mp_object_size: int | None = None,
        headers: Mapping[str, str] | None = None,
        host_override: str | None = None,
    ) -> Response:
        body = build_complete_mpu_xml(parts)
        hdrs = dict(headers or {})
        hdrs.setdefault("Content-Type", "application/xml")
        if mp_object_size is not None:
            hdrs["x-amz-mp-object-size"] = str(mp_object_size)
        ak, sk, tok = self._zonal_creds(session)
        return self.raw_request(
            "POST",
            f"/{key}",
            host=host_override or self.config.zonal_bucket_host(bucket),
            query=[("uploadId", upload_id)],
            headers=hdrs,
            body=body,
            service="s3express",
            access_key=ak,
            secret_key=sk,
            s3_session_token=tok,
        )

    def abort_multipart_upload(
        self,
        bucket: str,
        key: str,
        upload_id: str,
        *,
        session: SessionCredentials | None = None,
        host_override: str | None = None,
    ) -> Response:
        ak, sk, tok = self._zonal_creds(session)
        return self.raw_request(
            "DELETE",
            f"/{key}",
            host=host_override or self.config.zonal_bucket_host(bucket),
            query=[("uploadId", upload_id)],
            service="s3express",
            access_key=ak,
            secret_key=sk,
            s3_session_token=tok,
        )

    def copy_object_to_directory(
        self,
        dest_bucket: str,
        dest_key: str,
        copy_source: str,
        *,
        session: SessionCredentials | None = None,
        headers: Mapping[str, str] | None = None,
        host_override: str | None = None,
    ) -> Response:
        """CopyObject targeting a directory bucket (uses IAM creds per AWS S3 Express spec)."""
        hdrs = dict(headers or {})
        hdrs["x-amz-copy-source"] = copy_source
        ak, sk, tok = self._zonal_creds(session)
        return self.raw_request(
            "PUT",
            f"/{dest_key}",
            host=host_override or self.config.zonal_bucket_host(dest_bucket),
            headers=hdrs,
            service="s3express",
            access_key=ak,
            secret_key=sk,
            s3_session_token=tok,
        )

    def copy_object_to_general(
        self,
        dest_bucket: str,
        dest_key: str,
        copy_source: str,
        *,
        headers: Mapping[str, str] | None = None,
    ) -> Response:
        hdrs = dict(headers or {})
        hdrs["x-amz-copy-source"] = copy_source
        return self.raw_request(
            "PUT",
            f"/{dest_bucket}/{dest_key}",
            host=self.config.general_s3_host(),
            headers=hdrs,
            service="s3",
        )

    def upload_part_copy(
        self,
        dest_bucket: str,
        dest_key: str,
        upload_id: str,
        part_number: int,
        copy_source: str,
        *,
        copy_source_range: str | None = None,
        headers: Mapping[str, str] | None = None,
        host_override: str | None = None,
    ) -> Response:
        """UploadPartCopy targeting a directory bucket (uses IAM creds per AWS S3 Express spec)."""
        hdrs = dict(headers or {})
        hdrs["x-amz-copy-source"] = copy_source
        if copy_source_range:
            hdrs["x-amz-copy-source-range"] = copy_source_range
        return self.raw_request(
            "PUT",
            f"/{dest_key}",
            host=host_override or self.config.zonal_bucket_host(dest_bucket),
            query=[("partNumber", str(part_number)), ("uploadId", upload_id)],
            headers=hdrs,
            service="s3express",
        )

    # -- All 13 S3 Control Operations for Directory Buckets --

    def _s3control_headers(self, extra: Mapping[str, str] | None = None) -> dict[str, str]:
        hdrs = {"x-amz-account-id": self.config.account_id}
        if extra:
            hdrs.update(extra)
        return hdrs

    def create_access_point(
        self,
        name: str,
        bucket: str,
        *,
        prefixes: Sequence[str] | None = None,
        permissions: Sequence[str] | None = None,
        vpc_id: str | None = None,
        scope_xmlns: str | None = None,
    ) -> Response:
        body = build_create_access_point_xml(
            bucket, prefixes=prefixes, permissions=permissions, vpc_id=vpc_id, scope_xmlns=scope_xmlns
        )
        return self.raw_request(
            "PUT",
            f"/v20180820/accesspoint/{name}",
            host=self.config.regional_control_host(),
            headers=self._s3control_headers({"Content-Type": "application/xml"}),
            body=body,
            service="s3control",
        )

    def get_access_point(self, name: str) -> Response:
        return self.raw_request(
            "GET",
            f"/v20180820/accesspoint/{name}",
            host=self.config.regional_control_host(),
            headers=self._s3control_headers(),
            service="s3control",
        )

    def delete_access_point(self, name: str) -> Response:
        return self.raw_request(
            "DELETE",
            f"/v20180820/accesspoint/{name}",
            host=self.config.regional_control_host(),
            headers=self._s3control_headers(),
            service="s3control",
        )

    def list_access_points_for_directory_buckets(
        self,
        *,
        directory_bucket: str | None = None,
        max_results: int | None = None,
        next_token: str | None = None,
    ) -> Response:
        q: list[tuple[str, str]] = []
        if directory_bucket:
            q.append(("directoryBucket", directory_bucket))
        if max_results is not None:
            q.append(("maxResults", str(max_results)))
        if next_token:
            q.append(("nextToken", next_token))
        return self.raw_request(
            "GET",
            "/v20180820/accesspointfordirectory",
            host=self.config.regional_control_host(),
            query=q,
            headers=self._s3control_headers(),
            service="s3control",
        )

    def put_access_point_policy(self, name: str, policy_doc: Mapping[str, Any] | str) -> Response:
        body = build_access_point_policy_xml(policy_doc)
        return self.raw_request(
            "PUT",
            f"/v20180820/accesspoint/{name}/policy",
            host=self.config.regional_control_host(),
            headers=self._s3control_headers({"Content-Type": "application/xml"}),
            body=body,
            service="s3control",
        )

    def get_access_point_policy(self, name: str) -> Response:
        return self.raw_request(
            "GET",
            f"/v20180820/accesspoint/{name}/policy",
            host=self.config.regional_control_host(),
            headers=self._s3control_headers(),
            service="s3control",
        )

    def delete_access_point_policy(self, name: str) -> Response:
        return self.raw_request(
            "DELETE",
            f"/v20180820/accesspoint/{name}/policy",
            host=self.config.regional_control_host(),
            headers=self._s3control_headers(),
            service="s3control",
        )

    def put_access_point_scope(
        self,
        name: str,
        *,
        prefixes: Sequence[str] = (),
        permissions: Sequence[str] = ("GetObject", "PutObject"),
    ) -> Response:
        body = build_access_point_scope_xml(prefixes=prefixes, permissions=permissions)
        return self.raw_request(
            "PUT",
            f"/v20180820/accesspoint/{name}/scope",
            host=self.config.regional_control_host(),
            headers=self._s3control_headers({"Content-Type": "application/xml"}),
            body=body,
            service="s3control",
        )

    def get_access_point_scope(self, name: str) -> Response:
        return self.raw_request(
            "GET",
            f"/v20180820/accesspoint/{name}/scope",
            host=self.config.regional_control_host(),
            headers=self._s3control_headers(),
            service="s3control",
        )

    def delete_access_point_scope(self, name: str) -> Response:
        return self.raw_request(
            "DELETE",
            f"/v20180820/accesspoint/{name}/scope",
            host=self.config.regional_control_host(),
            headers=self._s3control_headers(),
            service="s3control",
        )

    def tag_resource(self, resource_arn: str, tags: Sequence[tuple[str, str]]) -> Response:
        body = build_tag_resource_xml(tags)
        return self.raw_request(
            "POST",
            f"/v20180820/tags/{resource_arn}",
            host=self.config.regional_control_host(),
            headers=self._s3control_headers({"Content-Type": "application/xml"}),
            body=body,
            service="s3control",
        )

    def untag_resource(self, resource_arn: str, tag_keys: Sequence[str]) -> Response:
        q = [("tagKeys", k) for k in tag_keys]
        return self.raw_request(
            "DELETE",
            f"/v20180820/tags/{resource_arn}",
            host=self.config.regional_control_host(),
            query=q,
            headers=self._s3control_headers(),
            service="s3control",
        )

    def list_tags_for_resource(self, resource_arn: str) -> Response:
        return self.raw_request(
            "GET",
            f"/v20180820/tags/{resource_arn}",
            host=self.config.regional_control_host(),
            headers=self._s3control_headers(),
            service="s3control",
        )

    # -- Unsupported / Unclassified Operation Probe --

    def probe_operation_on_directory(
        self,
        spec: ExpressOperationSpec,
        bucket: str,
        key: str,
        *,
        session: SessionCredentials | None = None,
    ) -> Response:
        """Issue a concrete HTTP probe for any unsupported or unclassified operation."""
        query = parse_query_pairs(spec.http_query) if spec.http_query else []
        body = spec.sample_body.encode("utf-8") if spec.sample_body else b""
        hdrs = {"Content-Type": "application/xml"} if body else {}

        if spec.http_scope == "object":
            ak, sk, tok = self._zonal_creds(session)
            return self.raw_request(
                spec.http_method,
                f"/{key}",
                host=self.config.zonal_bucket_host(bucket),
                query=query,
                headers=hdrs,
                body=body,
                service="s3express",
                access_key=ak,
                secret_key=sk,
                s3_session_token=tok,
            )
        if spec.http_scope == "bucket":
            return self.raw_request(
                spec.http_method,
                f"/{bucket}",
                host=self.config.regional_control_host(),
                query=query,
                headers=hdrs,
                body=body,
                service="s3express",
            )
        # Service-level unsupported ops (ListBuckets / WriteGetObjectResponse)
        path = "/WriteGetObjectResponse" if spec.operation == "WriteGetObjectResponse" else "/"
        return self.raw_request(
            spec.http_method,
            path,
            host=self.config.general_s3_host(),
            query=query,
            headers=hdrs,
            body=body,
            service="s3",
        )

    # -- Cleanup Helper --

    def force_cleanup_directory_bucket(self, bucket: str) -> None:
        """Abort MPUs, delete all objects, and delete a directory bucket (best-effort)."""
        try:
            sess_resp = self.create_session(bucket, session_mode="ReadWrite")
            sess = parse_create_session_xml(sess_resp.body, sess_resp.headers) if sess_resp.status == 200 else None
        except Exception:
            sess = None

        try:
            mpu_resp = self.list_multipart_uploads(bucket, session=sess)
            if mpu_resp.status == 200 and mpu_resp.body:
                root = ET.fromstring(mpu_resp.body)
                for up in xml_find_all(root, "Upload"):
                    k = xml_find_text(up, "Key")
                    uid = xml_find_text(up, "UploadId")
                    if k and uid:
                        self.abort_multipart_upload(bucket, k, uid, session=sess)
        except Exception:
            pass

        try:
            token: str | None = None
            for _ in range(100):
                lr = self.list_objects_v2(bucket, continuation_token=token, session=sess)
                if lr.status != 200 or not lr.body:
                    break
                parsed = parse_list_objects_v2_xml(lr.body)
                for k in parsed["Keys"]:
                    self.delete_object(bucket, k, session=sess)
                if not parsed["IsTruncated"]:
                    break
                token = parsed["NextContinuationToken"]
        except Exception:
            pass

        try:
            self.delete_directory_bucket(bucket)
        except Exception:
            pass


__all__ = [
    "ACCESS_POINT_ALLOWED_OPS",
    "ALL_OPERATIONS",
    "CaseFailed",
    "DEFAULT_ACCOUNT_ID",
    "DEFAULT_ALT_AZ_ID",
    "DEFAULT_AZ_ID",
    "DEFAULT_EXPRESS_DOMAIN",
    "DEFAULT_REGION",
    "E2E_GROUPS",
    "EndpointUnavailable",
    "EvidenceRecord",
    "ExpressClient",
    "ExpressConfig",
    "ExpressOperationSpec",
    "FORBIDDEN_REJECTION_ERROR_CODES",
    "MIN_MPU_NON_FINAL_PART_BYTES",
    "MISSING_HANDLER_TARGET_OPS",
    "OPERATIONS_BY_NAME",
    "READONLY_SESSION_OPS",
    "Response",
    "S3CONTROL_XMLNS",
    "S3_XMLNS",
    "SessionCredentials",
    "TARGET_ALL_OPS",
    "TARGET_REGIONAL_OPS",
    "TARGET_S3CONTROL_OPS",
    "TARGET_ZONAL_OPS",
    "UNCLASSIFIED_OPS",
    "UNSUPPORTED_OPS",
    "UNSUPPORTED_REJECTION_STATUSES",
    "UNSIGNED_PAYLOAD",
    "VALID_REJECTION_STATUSES",
    "build_access_point_policy_xml",
    "build_access_point_scope_xml",
    "build_bucket_encryption_xml",
    "build_complete_mpu_xml",
    "build_create_access_point_xml",
    "build_create_directory_bucket_xml",
    "build_delete_objects_xml",
    "build_directory_lifecycle_xml",
    "build_inventory_xml",
    "build_metrics_xml",
    "build_tag_resource_xml",
    "crc32_b64",
    "crc32_b64_from_int",
    "crc32_combine",
    "crc32_int",
    "crc32_int_from_b64",
    "crc32c_b64",
    "crc32c_combine",
    "crc32c_int",
    "crc64_b64_from_int",
    "crc64_int_from_b64",
    "crc64nvme_b64",
    "crc64nvme_combine",
    "crc64nvme_int",
    "deterministic_bytes",
    "directory_bucket_arn",
    "access_point_arn",
    "find_sensitive_leaks",
    "format_access_point_name",
    "format_directory_bucket_name",
    "format_http_date",
    "operation_matrix_summary",
    "parse_complete_mpu_xml",
    "parse_create_session_xml",
    "parse_delete_objects_xml",
    "parse_list_access_points_xml",
    "parse_list_directory_buckets_xml",
    "parse_list_objects_v2_xml",
    "parse_list_tags_xml",
    "presign_express_url",
    "redact_express_secrets",
    "redact_mapping",
    "sha256_b64",
    "sha256_hex",
    "sign_express_headers",
    "unique_directory_bucket",
    "validate_access_point_alias",
    "validate_directory_bucket_name",
]
