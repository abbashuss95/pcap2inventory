"""Writers for the inventory: HTML report, Excel workbook, CSV, JSON and Markdown (with a Mermaid diagram)."""

from .model import inventory_to_dict
from .write import write_all

__all__ = ["inventory_to_dict", "write_all"]
