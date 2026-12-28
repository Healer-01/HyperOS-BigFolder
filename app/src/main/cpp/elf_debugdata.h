#pragma once

#include <cstddef>
#include <cstdint>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace bigfolder {

struct SymbolInfo {
    uint64_t addr = 0;
    uint64_t size = 0;
};

using SymbolMap = std::unordered_map<std::string, SymbolInfo>;

struct ElfSegment {
    uint64_t vaddr = 0;
    uint64_t memsz = 0;
    uint64_t filesz = 0;
    uint64_t file_offset = 0;
    bool readable = false;
    bool writable = false;
    bool executable = false;
};

struct LoadedLibInfo {
    uintptr_t load_bias = 0;
    std::string dlpi_name;
    std::string backing_file_path;
    uint64_t backing_file_offset = 0;
    uint64_t mapped_end_vaddr = 0;
    std::vector<ElfSegment> segments;
};

// Finds a loaded shared library matching `suffix` (e.g. "libapp.so") via
// dl_iterate_phdr + /proc/self/maps (supports both extracted .so and APK-embedded .so).
bool FindLoadedLibrary(const char* suffix, LoadedLibInfo* out, std::string* err);

// Extracts `.gnu_debugdata` (XZ-compressed mini-ELF) from an ELF file on disk
// starting at `elf_file_offset` and collects symbols whose names are in `wanted_names`.
bool LoadDebugDataSymbolsFromFile(
    const std::string& file_path,
    uint64_t elf_file_offset,
    const std::unordered_set<std::string>& wanted_names,
    SymbolMap* out,
    std::string* err);

// Pure in-memory overload for offline/host verification tests.
bool LoadDebugDataSymbolsFromElfBuffer(
    const uint8_t* elf_data,
    size_t elf_size,
    const std::unordered_set<std::string>& wanted_names,
    SymbolMap* out,
    std::string* err);

// Reads a slice of ELF virtual address bytes directly from the clean backing ELF file on disk
// (translated via PT_LOAD headers) so static analysis is immune to in-memory patches made by
// other modules (e.g. HomeTweaks) before our callback runs.
bool ReadElfBytesAtVaddrFromFile(
    const std::string& file_path,
    uint64_t elf_file_offset,
    uint64_t vaddr,
    void* dst,
    size_t len);

// Parses PT_LOAD segments from an in-memory ELF header (mapped at `elf_base` or loaded buffer).
bool ParseElfLoadSegments(
    const uint8_t* elf_base,
    size_t elf_size,
    std::vector<ElfSegment>* out);

}  // namespace bigfolder
