"""In-memory demo data for the protected backend.

This is intentionally tiny — its only purpose is to give the security gateway
realistic traffic to analyze.
"""
from __future__ import annotations

PRODUCTS = [
    {"id": 1, "name": "Quantum Firewall Appliance", "category": "hardware", "price": 1299.00, "stock": 42},
    {"id": 2, "name": "Neural IDS Sensor", "category": "hardware", "price": 899.00, "stock": 18},
    {"id": 3, "name": "Zero-Trust Gateway License", "category": "software", "price": 499.00, "stock": 999},
    {"id": 4, "name": "Threat Intel Feed (1yr)", "category": "subscription", "price": 1499.00, "stock": 999},
    {"id": 5, "name": "SOC Analyst Headset", "category": "accessory", "price": 129.00, "stock": 230},
    {"id": 6, "name": "Encrypted USB Vault 256GB", "category": "accessory", "price": 79.00, "stock": 540},
    {"id": 7, "name": "SIEM Pro Suite", "category": "software", "price": 2399.00, "stock": 999},
    {"id": 8, "name": "Honeypot Deception Kit", "category": "software", "price": 349.00, "stock": 75},
    {"id": 9, "name": "Hardware Security Module", "category": "hardware", "price": 3199.00, "stock": 9},
    {"id": 10, "name": "Pentest Toolkit (Pro)", "category": "software", "price": 649.00, "stock": 120},
]

# Demo credentials. Passwords are obviously not production-grade.
USERS = {
    "analyst": {"password": "soc2024", "role": "analyst", "name": "Sam Analyst"},
    "admin": {"password": "admin123", "role": "admin", "name": "Avery Admin"},
    "guest": {"password": "guest", "role": "guest", "name": "Guest User"},
}


def find_product(pid: int):
    for p in PRODUCTS:
        if p["id"] == pid:
            return p
    return None


def search_products(query: str):
    q = (query or "").lower().strip()
    if not q:
        return PRODUCTS
    return [p for p in PRODUCTS if q in p["name"].lower() or q in p["category"].lower()]
