"""Database naming conventions for Sentinel SIEM.

Standardized naming conventions for database objects.
Ensures consistency across all tables, columns, and constraints.
"""

from __future__ import annotations


# Table naming convention
def generate_table_name(base_name: str) -> str:
    """Generate standardized table name.

    Args:
        base_name: The base entity name.

    Returns:
        Pluralized, snake_case table name.
    """
    # Simple pluralization
    if base_name.endswith("y") and base_name[-2] not in "aeiou":
        return base_name[:-1] + "ies"
    elif base_name.endswith("s") or base_name.endswith("x") or base_name.endswith("z"):
        return base_name + "es"
    else:
        return base_name + "s"


# Naming conventions dictionary for Alembic
NAMING_CONVENTION = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}


# Column naming conventions
COLUMN_PREFIXES = {
    "foreign_key": "fk_",
    "index": "ix_",
    "unique": "uq_",
}


# Relationship naming
def generate_relationship_name(target_table: str, relation_type: str = "many") -> str:
    """Generate relationship name.

    Args:
        target_table: The target table name.
        relation_type: "many" or "one".

    Returns:
        Standardized relationship name.
    """
    singular = target_table.rstrip("s")  # Simple singularization
    if relation_type == "many":
        return target_table  # Plural for collections
    return singular  # Singular for single references
