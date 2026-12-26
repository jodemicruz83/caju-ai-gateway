"""DynamoDB control-plane store (single table). Shared across Lambda instances."""

from __future__ import annotations

import os
import threading
from decimal import Decimal
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

try:
    from boto3.dynamodb.conditions import Attr, Key
except ImportError:  # optional until [dynamodb] extra is installed
    Attr = None  # type: ignore[assignment]
    Key = None  # type: ignore[assignment]


def parse_dynamodb_url(url: str) -> Tuple[str, str, bool]:
    """Return (table_name, region, memory_mode) from dynamodb://table?region=…"""
    parsed = urlparse(url)
    table = (parsed.netloc or parsed.path.lstrip("/") or "").strip()
    if not table:
        table = os.environ.get("CAJU_DYNAMODB_TABLE", "caju-cloud")
    query = parse_qs(parsed.query)
    region = (query.get("region") or [os.environ.get("AWS_REGION", "sa-east-1")])[0]
    memory = table in ("memory", ":memory:") or query.get("memory", ["0"])[0] == "1"
    if memory:
        table = table if table not in ("memory", ":memory:") else "caju-cloud-memory"
    return table, region, memory


class _MemoryDynamo:
    """In-process DynamoDB stand-in for unit tests (no AWS, no moto)."""

    def __init__(self) -> None:
        self._items: Dict[Tuple[str, str], Dict[str, Any]] = {}
        self._lock = threading.RLock()

    def put_item(self, *, TableName: str, Item: Dict[str, Any]) -> None:
        with self._lock:
            key = (str(Item["pk"]), str(Item["sk"]))
            self._items[key] = dict(Item)

    def get_item(self, *, TableName: str, Key: Dict[str, Any]) -> Dict[str, Any]:
        with self._lock:
            item = self._items.get((str(Key["pk"]), str(Key["sk"])))
            return {"Item": dict(item)} if item else {}

    def update_item(
        self,
        *,
        TableName: str,
        Key: Dict[str, Any],
        UpdateExpression: str,
        ExpressionAttributeNames: Dict[str, str],
        ExpressionAttributeValues: Dict[str, Any],
    ) -> None:
        with self._lock:
            item = self._items.get((str(Key["pk"]), str(Key["sk"])))
            if not item:
                raise KeyError("item not found")
            # Supports SET #profile = :profile only (profile update).
            if "SET" in UpdateExpression and "#profile" in UpdateExpression:
                item[ExpressionAttributeNames["#profile"]] = ExpressionAttributeValues[":profile"]
                self._items[(str(Key["pk"]), str(Key["sk"]))] = item

    def query(
        self,
        *,
        TableName: str,
        KeyConditionExpression: str,
        ExpressionAttributeValues: Dict[str, Any],
        IndexName: Optional[str] = None,
        FilterExpression: Optional[str] = None,
        Select: Optional[str] = None,
        ScanIndexForward: bool = True,
    ) -> Dict[str, Any]:
        with self._lock:
            items = list(self._items.values())
            if IndexName == "gsi1":
                gsi1pk = ExpressionAttributeValues[":gsi1pk"]
                matched = [i for i in items if i.get("gsi1pk") == gsi1pk]
            else:
                pk = ExpressionAttributeValues[":pk"]
                matched = [i for i in items if i.get("pk") == pk]
                if "begins_with" in KeyConditionExpression:
                    prefix = ExpressionAttributeValues[":sk"]
                    matched = [i for i in matched if str(i.get("sk", "")).startswith(str(prefix))]
            if FilterExpression and "created_epoch >= :since" in FilterExpression:
                since = float(ExpressionAttributeValues[":since"])
                matched = [i for i in matched if float(i.get("created_epoch", 0)) >= since]
            matched.sort(key=lambda i: str(i.get("sk", "")), reverse=not ScanIndexForward)
            if Select == "COUNT":
                return {"Count": len(matched), "Items": []}
            return {"Count": len(matched), "Items": [dict(i) for i in matched]}

    def delete_item(self, *, TableName: str, Key: Dict[str, Any]) -> None:
        with self._lock:
            self._items.pop((str(Key["pk"]), str(Key["sk"])), None)

    def scan(self, *, TableName: str) -> Dict[str, Any]:
        with self._lock:
            return {"Items": [dict(i) for i in self._items.values()]}


def _to_dynamo_number(value: float | int) -> Decimal:
    return Decimal(str(value))


def _from_dynamo(value: Any) -> Any:
    if isinstance(value, Decimal):
        if value % 1 == 0:
            return int(value)
        return float(value)
    return value


def _normalize_item(item: Dict[str, Any]) -> Dict[str, Any]:
    return {k: _from_dynamo(v) for k, v in item.items()}


class DynamoCloudStore:
    """Single-table design shared by Lambda microservices.

    Keys:
      pk=ORG#<org_id> sk=META
      pk=ORG#<org_id> sk=PROJECT#<project_id>
      pk=ORG#<org_id> sk=KEY#<key_id>   (+ gsi1pk=KEYHASH#<hash>)
      pk=ORG#<org_id> sk=USAGE#<epoch>#<id>
      pk=ORG#<org_id> sk=BILL#<id>
    """

    backend = "dynamodb"

    def __init__(self, url: str) -> None:
        self.url = url
        self.table_name, self.region, memory = parse_dynamodb_url(url)
        self._lock = threading.RLock()
        if memory:
            self._client: Any = _MemoryDynamo()
            self.memory = True
        else:
            try:
                import boto3
            except ImportError as exc:
                raise RuntimeError(
                    "DynamoDB requires boto3. pip install 'llm-guardrails-lite[dynamodb]'"
                ) from exc
            self._client = boto3.client("dynamodb", region_name=self.region)
            # Resource API uses native types; prefer resource Table for put/get.
            self._resource = boto3.resource("dynamodb", region_name=self.region)
            self._table = self._resource.Table(self.table_name)
            self.memory = False
            if os.environ.get("CAJU_DYNAMODB_CREATE", "").strip() in ("1", "true", "yes"):
                self.ensure_table()

    def ensure_table(self) -> None:
        if self.memory:
            return
        existing = self._client.list_tables().get("TableNames") or []
        if self.table_name in existing:
            return
        self._client.create_table(
            TableName=self.table_name,
            BillingMode="PAY_PER_REQUEST",
            AttributeDefinitions=[
                {"AttributeName": "pk", "AttributeType": "S"},
                {"AttributeName": "sk", "AttributeType": "S"},
                {"AttributeName": "gsi1pk", "AttributeType": "S"},
                {"AttributeName": "gsi1sk", "AttributeType": "S"},
            ],
            KeySchema=[
                {"AttributeName": "pk", "KeyType": "HASH"},
                {"AttributeName": "sk", "KeyType": "RANGE"},
            ],
            GlobalSecondaryIndexes=[
                {
                    "IndexName": "gsi1",
                    "KeySchema": [
                        {"AttributeName": "gsi1pk", "KeyType": "HASH"},
                        {"AttributeName": "gsi1sk", "KeyType": "RANGE"},
                    ],
                    "Projection": {"ProjectionType": "ALL"},
                }
            ],
        )
        waiter = self._client.get_waiter("table_exists")
        waiter.wait(TableName=self.table_name)

    def _put(self, item: Dict[str, Any]) -> None:
        with self._lock:
            if self.memory:
                self._client.put_item(TableName=self.table_name, Item=item)
            else:
                # Convert floats to Decimal for boto3.
                payload = {
                    k: (_to_dynamo_number(v) if isinstance(v, float) else v)
                    for k, v in item.items()
                }
                self._table.put_item(Item=payload)

    def _get(self, pk: str, sk: str) -> Optional[Dict[str, Any]]:
        with self._lock:
            if self.memory:
                resp = self._client.get_item(
                    TableName=self.table_name, Key={"pk": pk, "sk": sk}
                )
                item = resp.get("Item")
                return _normalize_item(item) if item else None
            resp = self._table.get_item(Key={"pk": pk, "sk": sk})
            item = resp.get("Item")
            return _normalize_item(item) if item else None

    def _query(
        self,
        *,
        pk: Optional[str] = None,
        sk_prefix: Optional[str] = None,
        gsi1pk: Optional[str] = None,
        since_epoch: Optional[float] = None,
        count_only: bool = False,
    ) -> List[Dict[str, Any]] | int:
        with self._lock:
            if self.memory:
                values: Dict[str, Any] = {}
                if gsi1pk is not None:
                    values[":gsi1pk"] = gsi1pk
                    expr = "gsi1pk = :gsi1pk"
                    index = "gsi1"
                else:
                    values[":pk"] = pk
                    expr = "pk = :pk"
                    index = None
                    if sk_prefix is not None:
                        values[":sk"] = sk_prefix
                        expr += " AND begins_with(sk, :sk)"
                filt = None
                if since_epoch is not None:
                    values[":since"] = since_epoch
                    filt = "created_epoch >= :since"
                resp = self._client.query(
                    TableName=self.table_name,
                    KeyConditionExpression=expr,
                    ExpressionAttributeValues=values,
                    IndexName=index,
                    FilterExpression=filt,
                    Select="COUNT" if count_only else None,
                )
                if count_only:
                    return int(resp.get("Count") or 0)
                return [_normalize_item(i) for i in resp.get("Items") or []]

            if Key is None or Attr is None:
                raise RuntimeError(
                    "DynamoDB requires boto3. pip install 'llm-guardrails-lite[dynamodb]'"
                )
            kwargs: Dict[str, Any] = {}
            if gsi1pk is not None:
                kwargs["IndexName"] = "gsi1"
                kwargs["KeyConditionExpression"] = Key("gsi1pk").eq(gsi1pk)
            else:
                cond = Key("pk").eq(pk)
                if sk_prefix is not None:
                    cond = cond & Key("sk").begins_with(sk_prefix)
                kwargs["KeyConditionExpression"] = cond
            if since_epoch is not None:
                kwargs["FilterExpression"] = Attr("created_epoch").gte(
                    _to_dynamo_number(since_epoch)
                )
            if count_only:
                kwargs["Select"] = "COUNT"
            resp = self._table.query(**kwargs)
            if count_only:
                return int(resp.get("Count") or 0)
            return [_normalize_item(i) for i in resp.get("Items") or []]

    def create_organization(
        self,
        *,
        org_id: str,
        name: str,
        email: str,
        plan: str,
        residency: str,
        created_at: str,
    ) -> None:
        self._put(
            {
                "pk": f"ORG#{org_id}",
                "sk": "META",
                "entity": "organization",
                "id": org_id,
                "name": name,
                "email": email,
                "plan": plan,
                "residency": residency,
                "created_at": created_at,
            }
        )

    def create_project(
        self,
        *,
        project_id: str,
        org_id: str,
        name: str,
        profile: str,
        features_json: str,
        created_at: str,
    ) -> None:
        self._put(
            {
                "pk": f"ORG#{org_id}",
                "sk": f"PROJECT#{project_id}",
                "entity": "project",
                "id": project_id,
                "org_id": org_id,
                "name": name,
                "profile": profile,
                "features_json": features_json,
                "created_at": created_at,
            }
        )

    def create_api_key(
        self,
        *,
        key_id: str,
        org_id: str,
        project_id: str,
        name: str,
        key_hash: str,
        key_prefix: str,
        revoked: int,
        created_at: str,
    ) -> None:
        self._put(
            {
                "pk": f"ORG#{org_id}",
                "sk": f"KEY#{key_id}",
                "entity": "api_key",
                "id": key_id,
                "org_id": org_id,
                "project_id": project_id,
                "name": name,
                "key_hash": key_hash,
                "key_prefix": key_prefix,
                "revoked": int(revoked),
                "created_at": created_at,
                "gsi1pk": f"KEYHASH#{key_hash}",
                "gsi1sk": f"ORG#{org_id}",
            }
        )

    def lookup_api_key(self, key_hash: str) -> Optional[Dict[str, Any]]:
        rows = self._query(gsi1pk=f"KEYHASH#{key_hash}")
        if not isinstance(rows, list) or not rows:
            return None
        key_row = rows[0]
        org_id = str(key_row["org_id"])
        project_id = str(key_row["project_id"])
        org = self._get(f"ORG#{org_id}", "META")
        project = self._get(f"ORG#{org_id}", f"PROJECT#{project_id}")
        if not org or not project:
            return None
        return {
            "key_id": key_row["id"],
            "org_id": org_id,
            "project_id": project_id,
            "revoked": int(key_row.get("revoked") or 0),
            "plan": org["plan"],
            "residency": org["residency"],
            "profile": project["profile"],
        }

    def update_project_profile(self, project_id: str, org_id: str, profile: str) -> None:
        with self._lock:
            if self.memory:
                self._client.update_item(
                    TableName=self.table_name,
                    Key={"pk": f"ORG#{org_id}", "sk": f"PROJECT#{project_id}"},
                    UpdateExpression="SET #profile = :profile",
                    ExpressionAttributeNames={"#profile": "profile"},
                    ExpressionAttributeValues={":profile": profile},
                )
                return
            self._table.update_item(
                Key={"pk": f"ORG#{org_id}", "sk": f"PROJECT#{project_id}"},
                UpdateExpression="SET #profile = :profile",
                ExpressionAttributeNames={"#profile": "profile"},
                ExpressionAttributeValues={":profile": profile},
            )

    def count_usage_since(self, org_id: str, since_epoch: float) -> int:
        result = self._query(
            pk=f"ORG#{org_id}",
            sk_prefix="USAGE#",
            since_epoch=since_epoch,
            count_only=True,
        )
        return int(result)

    def add_usage_event(
        self,
        *,
        event_id: str,
        org_id: str,
        project_id: str,
        action: str,
        input_type: str,
        latency_ms: float,
        created_at: str,
        created_epoch: float,
    ) -> None:
        # Zero-pad epoch so SK sorts chronologically.
        sk = f"USAGE#{created_epoch:020.6f}#{event_id}"
        self._put(
            {
                "pk": f"ORG#{org_id}",
                "sk": sk,
                "entity": "usage",
                "id": event_id,
                "org_id": org_id,
                "project_id": project_id,
                "action": action,
                "input_type": input_type,
                "latency_ms": float(latency_ms),
                "created_at": created_at,
                "created_epoch": float(created_epoch),
            }
        )

    def purge_usage_before(self, org_id: str, cutoff_epoch: float) -> None:
        rows = self._query(pk=f"ORG#{org_id}", sk_prefix="USAGE#")
        if not isinstance(rows, list):
            return
        for row in rows:
            if float(row.get("created_epoch") or 0) < cutoff_epoch:
                with self._lock:
                    key = {"pk": row["pk"], "sk": row["sk"]}
                    if self.memory:
                        self._client.delete_item(TableName=self.table_name, Key=key)
                    else:
                        self._table.delete_item(Key=key)

    def add_billing_event(
        self,
        *,
        event_id: str,
        org_id: str,
        scans: int,
        stripe_status: str,
        created_at: str,
    ) -> None:
        self._put(
            {
                "pk": f"ORG#{org_id}",
                "sk": f"BILL#{event_id}",
                "entity": "billing",
                "id": event_id,
                "org_id": org_id,
                "scans": int(scans),
                "stripe_status": stripe_status,
                "created_at": created_at,
            }
        )

    def list_billing_events(self, org_id: Optional[str] = None) -> List[Dict[str, Any]]:
        if org_id:
            rows = self._query(pk=f"ORG#{org_id}", sk_prefix="BILL#")
            return rows if isinstance(rows, list) else []
        if self.memory:
            items = self._client.scan(TableName=self.table_name).get("Items") or []
            return [
                _normalize_item(i)
                for i in items
                if str(i.get("sk", "")).startswith("BILL#")
            ]
        # Avoid full table scan on real DynamoDB without org scope.
        return []

    def dump_text(self) -> str:
        buckets: Dict[str, List[Dict[str, Any]]] = {
            "organizations": [],
            "projects": [],
            "api_keys": [],
            "usage_events": [],
            "billing_events": [],
        }
        if self.memory:
            items = self._client.scan(TableName=self.table_name).get("Items") or []
        else:
            items = []
            resp = self._table.scan()
            items.extend(resp.get("Items") or [])
            while resp.get("LastEvaluatedKey"):
                resp = self._table.scan(ExclusiveStartKey=resp["LastEvaluatedKey"])
                items.extend(resp.get("Items") or [])
        for raw in items:
            item = _normalize_item(raw)
            entity = item.get("entity")
            if entity == "organization":
                buckets["organizations"].append(
                    {
                        "id": item["id"],
                        "name": item["name"],
                        "email": item["email"],
                        "plan": item["plan"],
                        "residency": item["residency"],
                        "created_at": item["created_at"],
                    }
                )
            elif entity == "project":
                buckets["projects"].append(
                    {
                        "id": item["id"],
                        "org_id": item["org_id"],
                        "name": item["name"],
                        "profile": item["profile"],
                        "features_json": item["features_json"],
                        "created_at": item["created_at"],
                    }
                )
            elif entity == "api_key":
                buckets["api_keys"].append(
                    {
                        "id": item["id"],
                        "org_id": item["org_id"],
                        "project_id": item["project_id"],
                        "name": item["name"],
                        "key_hash": item["key_hash"],
                        "key_prefix": item["key_prefix"],
                        "revoked": item["revoked"],
                        "created_at": item["created_at"],
                    }
                )
            elif entity == "usage":
                buckets["usage_events"].append(
                    {
                        "id": item["id"],
                        "org_id": item["org_id"],
                        "project_id": item["project_id"],
                        "action": item["action"],
                        "input_type": item["input_type"],
                        "latency_ms": item["latency_ms"],
                        "created_at": item["created_at"],
                        "created_epoch": item["created_epoch"],
                    }
                )
            elif entity == "billing":
                buckets["billing_events"].append(
                    {
                        "id": item["id"],
                        "org_id": item["org_id"],
                        "scans": item["scans"],
                        "stripe_status": item["stripe_status"],
                        "created_at": item["created_at"],
                    }
                )
        return "\n".join(f"{name}:{rows}" for name, rows in buckets.items())
