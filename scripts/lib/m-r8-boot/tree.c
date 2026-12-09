/* SPDX-License-Identifier: GPL-2.0-only */
#include <libfdt.h>

extern char _start[], inner_image[], image_end[];
extern char runtime_tree[], board_tree[], boot_args[];

#define MAX_FDT (2U * 1024 * 1024)
#define TREE_CAPACITY (256U * 1024)
#define MAX_MEMORY_CELLS 128

struct range {
	uint64_t start, end;
};

static bool valid(struct range r)
{
	return r.start < r.end && r.end <= (1ULL << 48);
}

static bool overlaps(struct range a, struct range b)
{
	return a.start < b.end && b.start < a.end;
}

static bool contains(struct range outer, struct range inner)
{
	return outer.start <= inner.start && outer.end >= inner.end;
}

static uint64_t cells64(const fdt32_t *cells)
{
	return ((uint64_t)fdt32_to_cpu(cells[0]) << 32) | fdt32_to_cpu(cells[1]);
}

static uint64_t read_address(const void *tree, int node, const char *name)
{
	int len;
	const fdt32_t *p = fdt_getprop(tree, node, name, &len);

	if (p && len == 8)
		return cells64(p);
	if (p && len == 4)
		return fdt32_to_cpu(*p);
	return 0;
}

static bool safe_reservation(struct range reserved, struct range image,
			     struct range initrd)
{
	return valid(reserved) && !overlaps(reserved, image) && !overlaps(reserved, initrd);
}

static bool check_reservations(const void *tree, struct range image,
			       struct range initrd, void *carry_to)
{
	int count = fdt_num_mem_rsv(tree);
	int node, root;

	if (count < 0)
		return false;
	for (int i = 0; i < count; i++) {
		uint64_t start, size;

		if (fdt_get_mem_rsv(tree, i, &start, &size) ||
		    !safe_reservation((struct range){start, start + size}, image, initrd))
			return false;
		if (carry_to && fdt_add_mem_rsv(carry_to, start, size))
			return false;
	}

	root = fdt_path_offset(tree, "/reserved-memory");
	if (root == -FDT_ERR_NOTFOUND)
		return true;
	if (root < 0 || fdt_address_cells(tree, root) != 2 || fdt_size_cells(tree, root) != 2)
		return false;
	fdt_for_each_subnode(node, tree, root) {
		int len;
		const fdt32_t *reg = fdt_getprop(tree, node, "reg", &len);

		if (!reg && len == -FDT_ERR_NOTFOUND)
			continue; /* Dynamic allocation, no address to protect here. */
		if (!reg || len <= 0 || len % 16)
			return false;
		for (int i = 0; i < len / 4; i += 4) {
			uint64_t start = cells64(reg + i);
			uint64_t size = cells64(reg + i + 2);

			if (!safe_reservation((struct range){start, start + size}, image, initrd))
				return false;
			if (carry_to && fdt_add_mem_rsv(carry_to, start, size))
				return false;
		}
	}
	return node == -FDT_ERR_NOTFOUND;
}

static bool copy_memory(const void *source, void *dest, struct range image,
			struct range initrd)
{
	fdt32_t cells[MAX_MEMORY_CELLS];
	int used = 0, node;
	bool image_in_ram = false, initrd_in_ram = false;

	fdt_for_each_subnode(node, source, 0) {
		int len;
		const char *type = fdt_getprop(source, node, "device_type", &len);
		const fdt32_t *reg;

		if (!type || len != sizeof("memory") || memcmp(type, "memory", len))
			continue;
		reg = fdt_getprop(source, node, "reg", &len);
		if (!reg || len <= 0 || len % 16 || len / 4 > MAX_MEMORY_CELLS - used)
			return false;
		for (int i = 0; i < len / 4; i += 4) {
			uint64_t start = cells64(reg + i);
			struct range ram = {start, start + cells64(reg + i + 2)};

			if (!valid(ram))
				return false;
			image_in_ram |= contains(ram, image);
			initrd_in_ram |= contains(ram, initrd);
		}
		memcpy(cells + used, reg, len);
		used += len / 4;
	}
	if (node != -FDT_ERR_NOTFOUND || !image_in_ram || !initrd_in_ram)
		return false;

	/* Replace any static memory map in the embedded board tree. */
	for (;;) {
		fdt_for_each_subnode(node, dest, 0) {
			int len;
			const char *type = fdt_getprop(dest, node, "device_type", &len);

			if (type && len == sizeof("memory") && !memcmp(type, "memory", len))
				break;
		}
		if (node == -FDT_ERR_NOTFOUND)
			break;
		if (node < 0 || fdt_del_node(dest, node))
			return false;
	}
	node = fdt_add_subnode(dest, 0, "memory");
	return node >= 0 && !fdt_setprop_string(dest, node, "device_type", "memory") &&
		!fdt_setprop(dest, node, "reg", cells, used * sizeof(fdt32_t));
}

void *prepare_tree(const void *abl)
{
	struct range image = {(uintptr_t)_start, (uintptr_t)image_end};
	struct range initrd, input;
	uint64_t base;
	int chosen;

	if (!abl || ((uintptr_t)abl & 7) || ((uintptr_t)inner_image & 0x1fffff) ||
	    fdt_check_header(abl) || fdt_totalsize(abl) > MAX_FDT ||
	    !valid(image) ||
	    fdt_address_cells(abl, 0) != 2 || fdt_size_cells(abl, 0) != 2)
		return NULL;
	chosen = fdt_path_offset(abl, "/chosen");
	if (chosen < 0)
		return NULL;
	initrd.start = read_address(abl, chosen, "linux,initrd-start");
	initrd.end = read_address(abl, chosen, "linux,initrd-end");
	input = (struct range){(uintptr_t)abl, (uintptr_t)abl + fdt_totalsize(abl)};
	base = (initrd.start < image.start ? initrd.start : image.start) & ~((1ULL << 30) - 1);
	if (!valid(initrd) || !valid(input) || overlaps(image, initrd) ||
	    overlaps(input, image) || overlaps(input, initrd) ||
	    initrd.end > (base + (32ULL << 30)) || image.end > (base + (32ULL << 30)) ||
	    !check_reservations(board_tree, image, initrd, NULL) ||
	    fdt_open_into(board_tree, runtime_tree, TREE_CAPACITY) ||
	    !check_reservations(abl, image, initrd, runtime_tree) ||
	    !copy_memory(abl, runtime_tree, image, initrd))
		return NULL;

	chosen = fdt_path_offset(runtime_tree, "/chosen");
	if (chosen == -FDT_ERR_NOTFOUND)
		chosen = fdt_add_subnode(runtime_tree, 0, "chosen");
	if (chosen < 0 ||
	    fdt_setprop_u64(runtime_tree, chosen, "linux,initrd-start", initrd.start) ||
	    fdt_setprop_u64(runtime_tree, chosen, "linux,initrd-end", initrd.end) ||
	    fdt_setprop_string(runtime_tree, chosen, "bootargs", boot_args) ||
	    fdt_pack(runtime_tree))
		return NULL;
	return runtime_tree;
}
