// SPDX-License-Identifier: BSD-3-Clause

#define _GNU_SOURCE

#include <stdio.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <elf.h>
#include <string.h>

void *map_elf(const char *filename)
{
	// This part helps you store the content of the ELF file inside the buffer.
	struct stat st;
	void *file;
	int fd;

	fd = open(filename, O_RDONLY);
	if (fd < 0) {
		perror("open");
		exit(1);
	}

	fstat(fd, &st);

	file = mmap(NULL, st.st_size, PROT_READ, MAP_PRIVATE, fd, 0);
	if (file == MAP_FAILED) {
		perror("mmap");
		close(fd);
		exit(1);
	}

	return file;
}

void load_and_run(const char *filename, int argc, char **argv, char **envp)
{
	// Contents of the ELF file are in the buffer: elf_contents[x] is the x-th byte of the ELF file.
	void *elf_contents = map_elf(filename);

	/**
	 * TODO: ELF Header Validation
	 * Validate ELF magic bytes - "Not a valid ELF file" + exit code 3 if invalid.
	 * Validate ELF class is 64-bit (ELFCLASS64) - "Not a 64-bit ELF" + exit code 4 if invalid.
	 */
	Elf64_Ehdr *elf_ehdr = (Elf64_Ehdr *)elf_contents;

	if (elf_ehdr->e_ident[EI_MAG0] != ELFMAG0 ||
		elf_ehdr->e_ident[EI_MAG1] != ELFMAG1 ||
		elf_ehdr->e_ident[EI_MAG2] != ELFMAG2 ||
		elf_ehdr->e_ident[EI_MAG3] != ELFMAG3) {
		fprintf(stderr, "Not a valid ELF file\n");
		exit(3);
	}

	if (elf_ehdr->e_ident[EI_CLASS] != ELFCLASS64) {
		fprintf(stderr, "Not a 64-bit ELF\n");
		exit(4);
	}

	/**
	 * TODO: Load PT_LOAD segments
	 * For minimal syscall-only binaries.
	 * For each PT_LOAD segment:
	 * - Map the segments in memory. Permissions can be RWX for now.
	 */
	Elf64_Phdr *elf_phdr = (Elf64_Phdr *)((char *)elf_contents + elf_ehdr->e_phoff);
//se vor crea in memorie zone unde sa fie copiat codul si datele din
//fiecare fisier din Elf64_Phdr

	size_t page_size = getpagesize();

	for (size_t i = 0; i < elf_ehdr->e_phnum; i++) {
		if (elf_phdr[i].p_type == PT_LOAD) {

			Elf64_Addr seg_start = elf_phdr[i].p_vaddr & ~(page_size - 1);
			Elf64_Addr seg_end = (elf_phdr[i].p_vaddr + elf_phdr[i].p_memsz + page_size - 1) & ~(page_size - 1);
			size_t map_size = seg_end - seg_start;

			void *dest = mmap((void *)seg_start, map_size,
			    PROT_READ | PROT_WRITE | PROT_EXEC,
				MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);

			if (dest == MAP_FAILED) {
				perror("mmap");
				exit(5);
			}
//
			void *source = (char *)elf_contents + elf_phdr[i].p_offset;

			memcpy((void *)elf_phdr[i].p_vaddr, source, elf_phdr[i].p_filesz);

			if (elf_phdr[i].p_memsz > elf_phdr[i].p_filesz) {
				memset((char *)elf_phdr[i].p_vaddr + elf_phdr[i].p_filesz, 0,
				elf_phdr[i].p_memsz - elf_phdr[i].p_filesz);
			}
		}
	}

	/**
	 * TODO: Load Memory Regions with Correct Permissions
	 * For each PT_LOAD segment:
	 *	- Set memory permissions according to program header p_flags (PF_R, PF_W, PF_X).
	 *	- Use mprotect() or map with the correct permissions directly using mmap().
	 */
	for (size_t i = 0; i < elf_ehdr->e_phnum; i++) {
		if (elf_phdr[i].p_type == PT_LOAD) {
			Elf64_Addr seg_start = elf_phdr[i].p_vaddr & ~(page_size - 1);
			Elf64_Addr seg_end = (elf_phdr[i].p_vaddr + elf_phdr[i].p_memsz + page_size - 1) & ~(page_size - 1);
			size_t map_size = seg_end - seg_start;

			int pr = 0;

			if (elf_phdr[i].p_flags & PF_R)
				pr |= PROT_READ;

			if (elf_phdr[i].p_flags & PF_W)
				pr |= PROT_WRITE;

			if (elf_phdr[i].p_flags & PF_X)
				pr |= PROT_EXEC;

			void *dst = mmap((void *)seg_start, map_size, PROT_READ | PROT_WRITE,
				MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);

			void *srs = (char *)elf_contents + elf_phdr[i].p_offset;

			memcpy((void *)elf_phdr[i].p_vaddr, srs, elf_phdr[i].p_filesz);

			if (elf_phdr[i].p_memsz > elf_phdr[i].p_filesz) {
				memset((char *)elf_phdr[i].p_vaddr + elf_phdr[i].p_filesz, 0,
				elf_phdr[i].p_memsz - elf_phdr[i].p_filesz);
			}

			if (mprotect((void *)seg_start, map_size, pr) < 0) {
				perror("mprotect");
				exit(6);
			}
		}
	}

	/**
	 * TODO: Support Static Non-PIE Binaries with libc
	 * Must set up a valid process stack, including:
	 *	- argc, argv, envp
	 *	- auxv vector (with entries like AT_PHDR, AT_PHENT, AT_PHNUM, etc.)
	 * Note: Beware of the AT_RANDOM, AT_PHDR entries, the application will crash if you do not set them up properly.
	 */
	size_t size = 8 * 1024 * 1024;//8MB

	char *stack = mmap(NULL, size, PROT_READ | PROT_WRITE,
						MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);

	if (stack == MAP_FAILED) {
		fprintf(stderr, "mmap for stack\n");
		exit(7);
	}

	//pointer la vf stack-ului
	void *sp = (char *)stack + size;

	sp = (void *)((size_t)sp & ~0xF);

	//mai intai string-uri
	size_t c_envp = 0;

	while (envp[c_envp])
		c_envp++;

	char *envp_addr[c_envp];

	for (int i = c_envp - 1; i >= 0; i--) {
		sp -= strlen(envp[i]) + 1;
		memcpy(sp, envp[i], strlen(envp[i]) + 1);
		envp_addr[i] = sp;
	}

	char *argv_addr[argc];

	for (int i = argc - 1; i >= 0; i--) {
		sp -= strlen(argv[i]) + 1;
		memcpy(sp, argv[i], strlen(argv[i]) + 1);
		argv_addr[i] = sp;
	}

	//pentru auxv
	sp -= 16;
	char *random = sp;

	for (int i = 0; i < 16; i++)
		random[i] = rand() & 0xFF;

	sp -= 8; *(size_t *)sp = 0;
	sp -= 8; *(size_t *)sp = AT_NULL;

	sp -= 8; *(size_t *)sp = (size_t)random;
	sp -= 8; *(size_t *)sp = AT_RANDOM;

	sp -= 8; *(size_t *)sp = page_size;
	sp -= 8; *(size_t *)sp = AT_PAGESZ;

	sp -= 8; *(size_t *)sp = (size_t)elf_contents + elf_ehdr->e_phoff;
	sp -= 8; *(size_t *)sp = AT_PHDR;

	sp -= 8; *(size_t *)sp = sizeof(Elf64_Phdr);
	sp -= 8; *(size_t *)sp = AT_PHENT;

	sp -= 8; *(size_t *)sp = elf_ehdr->e_phnum;
	sp -= 8; *(size_t *)sp = AT_PHNUM;


	//adrese
	sp -= 8;
	*(size_t *)sp = 0;
	for (int i = c_envp - 1; i >= 0; i--) {
		sp -= 8;
		*(size_t *)sp = (size_t)envp_addr[i];
	}

	sp -= 8;
	*(size_t *)sp = 0;
	for (int i = argc - 1; i >= 0; i--) {
		sp -= 8;
		*(size_t *)sp = (size_t)argv_addr[i];
	}

	sp -= sizeof(size_t);
	*(size_t *)sp = argc;

	void (*entry)() = (void (*)())elf_ehdr->e_entry;

	/**
	 * TODO: Support Static PIE Executables
	 * Map PT_LOAD segments at a random load base.
	 * Adjust virtual addresses of segments and entry point by load_base.
	 * Stack setup (argc, argv, envp, auxv) same as above.
	 */

	// TODO: Set the entry point and the stack pointer
	//void (*entry)() = NULL;

	// Transfer control
	__asm__ __volatile__(
			"mov %0, %%rsp\n"
			"xor %%rbp, %%rbp\n"
			"jmp *%1\n"
			:
			: "r"(sp), "r"(entry)
			: "memory"
			);
}

int main(int argc, char **argv, char **envp)
{
	if (argc < 2) {
		fprintf(stderr, "Usage: %s <static-elf-binary>\n", argv[0]);
		exit(1);
	}

	load_and_run(argv[1], argc - 1, &argv[1], envp);
	return 0;
}
