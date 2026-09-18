"""Control catalogue.

Control ID scheme: ``ZS-<PRODUCT>-<NN>``. IDs are stable and must never be
reused for a different assertion — downstream ticketing and exception
registries key on them.
"""

from .base import Control, all_controls, register, select

__all__ = ["Control", "all_controls", "register", "select"]
