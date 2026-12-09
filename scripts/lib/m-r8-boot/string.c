/* SPDX-License-Identifier: GPL-2.0-only */
#include <stdint.h>
#include <string.h>
#undef memchr
#undef strrchr

void *memcpy(void *dest, const void *source, size_t n)
{
	unsigned char *d = dest;
	const unsigned char *s = source;

	for (size_t i = 0; i < n; i++)
		d[i] = s[i];
	return dest;
}

void *memmove(void *dest, const void *source, size_t n)
{
	unsigned char *d = dest;
	const unsigned char *s = source;

	if ((uintptr_t)d <= (uintptr_t)s)
		return memcpy(dest, source, n);
	while (n) {
		n--;
		d[n] = s[n];
	}
	return dest;
}

void *memset(void *dest, int c, size_t n)
{
	unsigned char *d = dest;

	for (size_t i = 0; i < n; i++)
		d[i] = c;
	return dest;
}

int memcmp(const void *first, const void *second, size_t n)
{
	const unsigned char *a = first, *b = second;

	for (size_t i = 0; i < n; i++)
		if (a[i] != b[i])
			return a[i] - b[i];
	return 0;
}

void *memchr(const void *p, int c, size_t n)
{
	const unsigned char *s = p;

	for (size_t i = 0; i < n; i++)
		if (s[i] == (unsigned char)c)
			return (void *)(s + i);
	return NULL;
}

size_t strlen(const char *s)
{
	size_t n = 0;

	while (s[n])
		n++;
	return n;
}

int strcmp(const char *a, const char *b)
{
	while (*a && *a == *b) {
		a++;
		b++;
	}
	return (unsigned char)*a - (unsigned char)*b;
}

char *strrchr(const char *s, int c)
{
	const char *last = NULL;

	do {
		if ((unsigned char)*s == (unsigned char)c)
			last = s;
	} while (*s++);
	return (char *)last;
}
