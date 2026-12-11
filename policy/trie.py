"""Canonical, persistent (immutable) binary trie of CIDR -> record.

The trie stores one value per prefix and is kept in canonical form:

* **Complement preservation** — setting a subnet splits the covering leaf,
  copying its value to both children first, so the complementary segments
  keep their original value.
* **Sibling merge** — after every update, two sibling leaves with equal
  values (including both-empty) collapse into the parent segment, so the
  trie is always the minimal representation of the prefix->record mapping.
* **Lookup** walks to a leaf and returns that leaf's prefix: the merged
  segment actually hit, together with its record.

All updates are persistent: a new root is returned and untouched subtrees
are shared with the previous version, which is what makes cheap immutable
per-version snapshots possible.

Node protocol (consumed by ``mmdb.writer``): internal nodes expose
``left``/``right``/``size`` (internal-node count of the subtree), leaves
expose ``value``/``key``.
"""

from __future__ import annotations

from typing import Iterator, Optional, Tuple

from mmdb.encoder import canon_key

#: Bits 0..95 of the IPv4-mapped IPv6 prefix ::ffff:0.0.0.0/96 as a
#: full-width 128-bit integer (80 zero bits, then 16 one bits).
MAPPED_PREFIX_INT = 0xFFFF << 32
MAPPED_PREFIX_LEN = 96


class Leaf:
    """A uniform segment: every address below this point shares one value."""

    __slots__ = ("value", "key", "count")
    size = 0  # leaves own no internal nodes

    def __init__(self, value: Optional[dict]):
        self.value = value
        self.key = canon_key(value) if value is not None else None
        self.count = 0 if value is None else 1

    def __repr__(self):  # pragma: no cover - debugging aid
        return f"Leaf({self.value!r})"


class Node:
    """An internal branch; ``size`` counts internal nodes in the subtree."""

    __slots__ = ("left", "right", "size", "count")

    def __init__(self, left, right):
        self.left = left
        self.right = right
        self.size = 1 + left.size + right.size
        self.count = left.count + right.count

    def __repr__(self):  # pragma: no cover - debugging aid
        return f"Node(size={self.size}, count={self.count})"


#: The canonical empty leaf (no record for the whole address space).
EMPTY = Leaf(None)


def make_leaf(value: Optional[dict]):
    return EMPTY if value is None else Leaf(value)


def is_empty(root) -> bool:
    return isinstance(root, Leaf) and root.value is None


def _bit(prefix: int, pos: int, max_depth: int) -> int:
    return (prefix >> (max_depth - 1 - pos)) & 1


def _join(left, right):
    """Collapse equal sibling leaves into the parent, else branch."""
    if isinstance(left, Leaf) and isinstance(right, Leaf) and left.key == right.key:
        return left
    return Node(left, right)


def tset(root, prefix: int, plen: int, leaf: Leaf, max_depth: int):
    """Return a new trie with ``leaf`` set at ``prefix``/``plen``."""
    return _set(root, prefix, 0, plen, leaf, max_depth)


def _set(node, prefix: int, pos: int, plen: int, leaf: Leaf, max_depth: int):
    if pos == plen:
        return leaf
    if isinstance(node, Leaf):
        # Split: both complementary halves keep the original value.
        left = right = node
    else:
        left, right = node.left, node.right
    if _bit(prefix, pos, max_depth):
        left, right = left, _set(right, prefix, pos + 1, plen, leaf, max_depth)
    else:
        left, right = _set(left, prefix, pos + 1, plen, leaf, max_depth), right
    return _join(left, right)


def graft_at(root, prefix: int, plen: int, subtree, max_depth: int):
    """Return a new trie with ``subtree`` placed at ``prefix``/``plen``.

    Used to graft the IPv4 trie under ::ffff:0.0.0.0/96 of the IPv6 trie for
    combined IPv6-family exports.  Values outside the grafted path keep
    their original value (leaves split with value copying, as in ``tset``).
    """
    return _graft(root, prefix, 0, plen, subtree, max_depth)


def _graft(node, prefix: int, pos: int, plen: int, subtree, max_depth: int):
    if pos == plen:
        return subtree
    if isinstance(node, Leaf):
        left = right = node
    else:
        left, right = node.left, node.right
    if _bit(prefix, pos, max_depth):
        left, right = left, _graft(right, prefix, pos + 1, plen, subtree, max_depth)
    else:
        left, right = _graft(left, prefix, pos + 1, plen, subtree, max_depth), right
    return _join(left, right)


def tlookup(root, address: int, max_depth: int) -> Tuple[int, int, Optional[dict]]:
    """Look up ``address``; return (segment_prefix, segment_plen, record).

    The returned segment is the merged (canonical) segment that was hit;
    the record is ``None`` for an empty segment.
    """
    node = root
    prefix = 0
    depth = 0
    while isinstance(node, Node):
        bit = _bit(address, depth, max_depth)
        if bit:
            prefix |= 1 << (max_depth - 1 - depth)
        node = node.right if bit else node.left
        depth += 1
    return prefix, depth, node.value


def tlookup_value_at(root, prefix: int, plen: int, max_depth: int) -> Optional[dict]:
    """The uniform record covering ``prefix``/``plen``, or ``None`` if the
    segment is empty or not uniform (used as the base of a merge op)."""
    node = root
    for pos in range(plen):
        if isinstance(node, Leaf):
            return node.value
        node = node.right if _bit(prefix, pos, max_depth) else node.left
    return node.value if isinstance(node, Leaf) else None


def tentries(root, max_depth: int) -> Iterator[Tuple[int, int, dict]]:
    """Yield (prefix, plen, record) for every non-empty leaf, pre-order."""
    stack = [(root, 0, 0)]
    while stack:
        node, prefix, depth = stack.pop()
        if isinstance(node, Leaf):
            if node.value is not None:
                yield prefix, depth, node.value
        else:
            stack.append((node.right, prefix | (1 << (max_depth - 1 - depth)), depth + 1))
            stack.append((node.left, prefix, depth + 1))


def combined_view(ipv4_root, ipv6_root):
    """Pick the export tree for a version.

    Returns (root, max_depth, ip_version): a pure IPv4 tree when no IPv6
    networks exist, otherwise the IPv6 tree with the IPv4 trie grafted under
    ::ffff:0.0.0.0/96 (the standard IPv4-mapped space).
    """
    if is_empty(ipv6_root):
        return ipv4_root, 32, 4
    if is_empty(ipv4_root):
        return ipv6_root, 128, 6
    grafted = graft_at(ipv6_root, MAPPED_PREFIX_INT, MAPPED_PREFIX_LEN,
                       ipv4_root, 128)
    return grafted, 128, 6
