#include "elf_debugdata.h"

#include <cstring>
#include <fstream>
#include <sstream>
#include <vector>

#ifdef __ANDROID__
#include <elf.h>
#include <fcntl.h>
#include <link.h>
#include <unistd.h>
#else
#include <cstdio>
#endif

#include "third_party/xz/xz.h"

namespace bigfolder {

namespace {

// Portable ELF64 structures so host tests compile on Windows/Linux/Android identically.
struct Elf64Ehdr {
    uint8_t e_ident[16];
    uint16_t e_type;
    uint16_t e_machine;
    uint32_t e_version;
    uint64_t e_entry;
    uint64_t e_phoff;
    uint64_t e_shoff;
    uint32_t e_flags;
    uint16_t e_ehsize;
    uint16_t e_phentsize;
    uint16_t e_phnum;
    uint16_t e_shentsize;
    uint16_t e_shnum;
    uint16_t e_shstrndx;
};

struct Elf64Shdr {
    uint32_t sh_name;
    uint32_t sh_type;
    uint64_t sh_flags;
    uint64_t sh_addr;
    uint64_t sh_offset;
    uint64_t sh_size;
    uint32_t sh_link;
    uint32_t sh_info;
    uint64_t sh_addralign;
    uint64_t sh_entsize;
};

struct Elf64Sym {
    uint32_t st_name;
    uint8_t st_info;
    uint8_t st_other;
    uint16_t st_shndx;
    uint64_t st_value;
    uint64_t st_size;
};

struct Elf64Phdr {
    uint32_t p_type;
    uint32_t p_flags;
    uint64_t p_offset;
    uint64_t p_vaddr;
    uint64_t p_paddr;
    uint64_t p_filesz;
    uint64_t p_memsz;
    uint64_t p_align;
};

static_assert(sizeof(Elf64Ehdr) == 64);
static_assert(sizeof(Elf64Phdr) == 56);
static_assert(sizeof(Elf64Shdr) == 64);
static_assert(sizeof(Elf64Sym) == 24);

constexpr uint32_t kPtLoad = 1;
constexpr uint32_t kShtSymtab = 2;
constexpr uint32_t kShtStrtab = 3;
constexpr uint16_t kEmAarch64 = 183;

bool ValidateElf64Header(const Elf64Ehdr& ehdr, std::string* err) {
    if (ehdr.e_ident[0] != 0x7f || ehdr.e_ident[1] != 'E' ||
        ehdr.e_ident[2] != 'L' || ehdr.e_ident[3] != 'F') {
        if (err) *err = "Invalid ELF magic";
        return false;
    }
    if (ehdr.e_ident[4] != 2 || ehdr.e_ident[5] != 1) {
        if (err) *err = "Expected 64-bit little-endian ELF";
        return false;
    }
    if (ehdr.e_machine != kEmAarch64) {
        if (err) *err = "Expected AArch64 ELF";
        return false;
    }
    if (ehdr.e_shoff == 0 || ehdr.e_shnum == 0 || ehdr.e_shentsize < sizeof(Elf64Shdr) ||
        ehdr.e_shstrndx >= ehdr.e_shnum) {
        if (err) *err = "Missing or invalid section header table";
        return false;
    }
    return true;
}

bool DecompressXz(const uint8_t* in_data, size_t in_size, std::vector<uint8_t>* out, std::string* err) {
    static bool crc_inited = false;
    if (!crc_inited) {
        xz_crc32_init();
        xz_crc64_init();
        crc_inited = true;
    }

    constexpr size_t kMaxUncompressedBytes = 64u * 1024u * 1024u;

    // Fast path: XZ_SINGLE uses the output buffer directly as the LZMA2 dictionary,
    // avoiding a separate 64 MiB dictionary allocation when libapp.so uses dict prop 0x1c.
    // For the ~5.3 MiB mini-ELF, an initial 8 MiB buffer succeeds in one shot.
    for (size_t cap = 8u * 1024u * 1024u; cap <= kMaxUncompressedBytes; cap *= 2u) {
        struct xz_dec* single = xz_dec_init(XZ_SINGLE, 0);
        if (!single) break;

        out->resize(cap);
        struct xz_buf buf {};
        buf.in = in_data;
        buf.in_pos = 0;
        buf.in_size = in_size;
        buf.out = out->data();
        buf.out_pos = 0;
        buf.out_size = out->size();

        enum xz_ret ret = xz_dec_run(single, &buf);
        xz_dec_end(single);

        if (ret == XZ_STREAM_END) {
            out->resize(buf.out_pos);
            return true;
        }
        if (ret == XZ_BUF_ERROR) {
            continue;
        }
        // Any other status (e.g. XZ_UNSUPPORTED_CHECK) falls back to multi-call XZ_DYNALLOC.
        break;
    }

    // Fallback: multi-call XZ_DYNALLOC allowing up to 128 MiB dictionary.
    constexpr uint32_t kMaxDictBytes = 128u * 1024u * 1024u;
    struct xz_dec* dec = xz_dec_init(XZ_DYNALLOC, kMaxDictBytes);
    if (!dec) {
        if (err) *err = "xz_dec_init failed";
        return false;
    }

    out->clear();
    out->reserve(6u * 1024u * 1024u);

    std::vector<uint8_t> chunk(256u * 1024u);
    struct xz_buf buf {};
    buf.in = in_data;
    buf.in_pos = 0;
    buf.in_size = in_size;

    bool ok = false;
    while (true) {
        buf.out = chunk.data();
        buf.out_pos = 0;
        buf.out_size = chunk.size();

        enum xz_ret ret = xz_dec_run(dec, &buf);
        if (buf.out_pos > 0) {
            if (out->size() + buf.out_pos > kMaxUncompressedBytes) {
                if (err) *err = "Decompressed .gnu_debugdata exceeded safety cap";
                break;
            }
            out->insert(out->end(), chunk.begin(), chunk.begin() + static_cast<ptrdiff_t>(buf.out_pos));
        }

        if (ret == XZ_OK || ret == XZ_UNSUPPORTED_CHECK) {
            continue;
        }
        if (ret == XZ_STREAM_END) {
            ok = true;
            break;
        }
        if (err) {
            std::ostringstream oss;
            oss << "xz_dec_run failed with code " << static_cast<int>(ret);
            *err = oss.str();
        }
        break;
    }

    xz_dec_end(dec);
    return ok;
}

bool ParseMiniElfSymtab(
    const uint8_t* mini_elf,
    size_t mini_size,
    const std::unordered_set<std::string>& wanted_names,
    SymbolMap* out,
    std::string* err) {
    if (mini_size < sizeof(Elf64Ehdr)) {
        if (err) *err = "Mini-ELF truncated";
        return false;
    }

    Elf64Ehdr ehdr {};
    std::memcpy(&ehdr, mini_elf, sizeof(ehdr));
    if (!ValidateElf64Header(ehdr, err)) {
        return false;
    }

    const uint64_t sh_table_bytes = static_cast<uint64_t>(ehdr.e_shnum) * ehdr.e_shentsize;
    if (ehdr.e_shoff > mini_size || sh_table_bytes > mini_size - ehdr.e_shoff) {
        if (err) *err = "Mini-ELF section headers out of bounds";
        return false;
    }

    auto read_shdr = [&](uint16_t idx) -> Elf64Shdr {
        Elf64Shdr s {};
        std::memcpy(&s, mini_elf + ehdr.e_shoff + static_cast<uint64_t>(idx) * ehdr.e_shentsize, sizeof(s));
        return s;
    };

    const Elf64Shdr shstr = read_shdr(ehdr.e_shstrndx);
    if (shstr.sh_offset > mini_size || shstr.sh_size > mini_size - shstr.sh_offset) {
        if (err) *err = "Mini-ELF .shstrtab out of bounds";
        return false;
    }

    Elf64Shdr symtab {};
    bool found_symtab = false;
    for (uint16_t i = 0; i < ehdr.e_shnum; ++i) {
        Elf64Shdr s = read_shdr(i);
        if (s.sh_type == kShtSymtab) {
            symtab = s;
            found_symtab = true;
            break;
        }
    }
    if (!found_symtab || symtab.sh_link >= ehdr.e_shnum || symtab.sh_entsize < sizeof(Elf64Sym)) {
        if (err) *err = "Mini-ELF has no valid .symtab";
        return false;
    }

    const Elf64Shdr strtab = read_shdr(static_cast<uint16_t>(symtab.sh_link));
    if (strtab.sh_type != kShtStrtab ||
        symtab.sh_offset > mini_size || symtab.sh_size > mini_size - symtab.sh_offset ||
        strtab.sh_offset > mini_size || strtab.sh_size > mini_size - strtab.sh_offset) {
        if (err) *err = "Mini-ELF .symtab/.strtab out of bounds";
        return false;
    }

    const char* str_base = reinterpret_cast<const char*>(mini_elf + strtab.sh_offset);
    const size_t str_len = static_cast<size_t>(strtab.sh_size);
    const size_t sym_count = static_cast<size_t>(symtab.sh_size / symtab.sh_entsize);

    for (size_t i = 0; i < sym_count; ++i) {
        Elf64Sym sym {};
        std::memcpy(&sym, mini_elf + symtab.sh_offset + i * symtab.sh_entsize, sizeof(sym));
        if (sym.st_value == 0 || sym.st_name >= str_len) continue;

        // Safe NUL-terminated length check within .strtab bounds.
        const char* name_ptr = str_base + sym.st_name;
        const void* nul = std::memchr(name_ptr, '\0', str_len - sym.st_name);
        if (!nul) continue;

        std::string name(name_ptr, static_cast<const char*>(nul) - name_ptr);
        if (wanted_names.empty() || wanted_names.find(name) != wanted_names.end()) {
            (*out)[std::move(name)] = SymbolInfo{sym.st_value, sym.st_size};
        }
    }

    return true;
}

bool MatchesLibBasename(const std::string& str, const char* basename) {
    const size_t slen = std::strlen(basename);
    if (str.size() < slen) return false;
    if (str.compare(str.size() - slen, slen, basename) != 0) return false;
    return str.size() == slen || str[str.size() - slen - 1] == '/';
}

}  // namespace

#ifdef __ANDROID__
bool FindLoadedLibrary(const char* suffix, LoadedLibInfo* out, std::string* err) {
    struct Ctx {
        const char* suffix;
        LoadedLibInfo* out;
        bool found = false;
        uint64_t first_load_vaddr = UINT64_MAX;
        uint64_t first_load_offset = 0;
    } ctx{suffix, out, false, UINT64_MAX, 0};

    dl_iterate_phdr(
        [](struct dl_phdr_info* info, size_t, void* data) -> int {
            auto* c = static_cast<Ctx*>(data);
            if (!info->dlpi_name || info->dlpi_name[0] == '\0') return 0;
            std::string name(info->dlpi_name);
            if (!MatchesLibBasename(name, c->suffix)) return 0;
            c->out->load_bias = static_cast<uintptr_t>(info->dlpi_addr);
            c->out->dlpi_name = name;
            uint64_t max_end = 0;
            uint64_t min_vaddr = UINT64_MAX;
            uint64_t min_offset = 0;
            c->out->segments.clear();
            for (int i = 0; i < info->dlpi_phnum; ++i) {
                const auto& ph = info->dlpi_phdr[i];
                if (ph.p_type == PT_LOAD) {
                    ElfSegment seg {};
                    seg.vaddr = ph.p_vaddr;
                    seg.memsz = ph.p_memsz;
                    seg.filesz = ph.p_filesz;
                    seg.file_offset = ph.p_offset;
                    seg.readable = (ph.p_flags & PF_R) != 0;
                    seg.writable = (ph.p_flags & PF_W) != 0;
                    seg.executable = (ph.p_flags & PF_X) != 0;
                    c->out->segments.push_back(seg);

                    uint64_t seg_end = ph.p_vaddr + ph.p_memsz;
                    if (seg_end > max_end) max_end = seg_end;
                    if (ph.p_vaddr < min_vaddr) {
                        min_vaddr = ph.p_vaddr;
                        min_offset = ph.p_offset;
                    }
                }
            }
            c->out->mapped_end_vaddr = max_end;
            c->first_load_vaddr = (min_vaddr == UINT64_MAX) ? 0 : min_vaddr;
            c->first_load_offset = min_offset;
            c->found = true;
            return 1;
        },
        &ctx);

    if (!ctx.found) {
        if (err) *err = std::string("dl_iterate_phdr did not find ") + suffix;
        return false;
    }

    const uintptr_t expected_first_map_addr =
        out->load_bias + static_cast<uintptr_t>(ctx.first_load_vaddr & ~0xfffULL);

    // Resolve backing file path & file offset from /proc/self/maps at the first PT_LOAD mapping.
    std::ifstream maps("/proc/self/maps");
    std::string line;
    bool found_map = false;
    while (std::getline(maps, line)) {
        unsigned long long start = 0, end = 0, offset = 0;
        char perms[8] = {};
        int path_pos = 0;
        if (std::sscanf(line.c_str(), "%llx-%llx %7s %llx %*x:%*x %*u %n",
                        &start, &end, perms, &offset, &path_pos) >= 4) {
            if (static_cast<uintptr_t>(start) == expected_first_map_addr ||
                static_cast<uintptr_t>(start) == out->load_bias) {
                std::string path = (path_pos > 0 && static_cast<size_t>(path_pos) < line.size())
                    ? line.substr(static_cast<size_t>(path_pos))
                    : std::string();
                if (!path.empty()) {
                    const uint64_t adj = ctx.first_load_offset & ~0xfffULL;
                    out->backing_file_path = path;
                    out->backing_file_offset = (static_cast<uint64_t>(offset) >= adj)
                        ? (static_cast<uint64_t>(offset) - adj)
                        : static_cast<uint64_t>(offset);
                    found_map = true;
                    break;
                }
            }
        }
    }

    if (!found_map) {
        // Fallback: if dlpi_name is a regular filesystem path without "!/".
        if (out->dlpi_name.find("!/") == std::string::npos) {
            out->backing_file_path = out->dlpi_name;
            out->backing_file_offset = 0;
            return true;
        }
        if (err) *err = "Could not locate /proc/self/maps backing entry for load_bias";
        return false;
    }
    return true;
}
#else
bool FindLoadedLibrary(const char*, LoadedLibInfo*, std::string* err) {
    if (err) *err = "FindLoadedLibrary is only available on Android";
    return false;
}
#endif

bool LoadDebugDataSymbolsFromElfBuffer(
    const uint8_t* elf_data,
    size_t elf_size,
    const std::unordered_set<std::string>& wanted_names,
    SymbolMap* out,
    std::string* err) {
    if (!elf_data || elf_size < sizeof(Elf64Ehdr)) {
        if (err) *err = "ELF buffer too small";
        return false;
    }

    Elf64Ehdr ehdr {};
    std::memcpy(&ehdr, elf_data, sizeof(ehdr));
    if (!ValidateElf64Header(ehdr, err)) {
        return false;
    }

    const uint64_t sh_bytes = static_cast<uint64_t>(ehdr.e_shnum) * ehdr.e_shentsize;
    if (ehdr.e_shoff > elf_size || sh_bytes > elf_size - ehdr.e_shoff) {
        if (err) *err = "ELF section headers out of bounds";
        return false;
    }

    auto read_shdr = [&](uint16_t idx) -> Elf64Shdr {
        Elf64Shdr s {};
        std::memcpy(&s, elf_data + ehdr.e_shoff + static_cast<uint64_t>(idx) * ehdr.e_shentsize, sizeof(s));
        return s;
    };

    const Elf64Shdr shstr = read_shdr(ehdr.e_shstrndx);
    if (shstr.sh_offset > elf_size || shstr.sh_size > elf_size - shstr.sh_offset) {
        if (err) *err = "ELF .shstrtab out of bounds";
        return false;
    }

    const char* shstr_base = reinterpret_cast<const char*>(elf_data + shstr.sh_offset);
    const size_t shstr_len = static_cast<size_t>(shstr.sh_size);

    for (uint16_t i = 0; i < ehdr.e_shnum; ++i) {
        Elf64Shdr s = read_shdr(i);
        if (s.sh_name >= shstr_len) continue;
        const char* name_ptr = shstr_base + s.sh_name;
        const void* nul = std::memchr(name_ptr, '\0', shstr_len - s.sh_name);
        if (!nul) continue;
        if (std::string(name_ptr, static_cast<const char*>(nul) - name_ptr) == ".gnu_debugdata") {
            if (s.sh_offset > elf_size || s.sh_size > elf_size - s.sh_offset || s.sh_size == 0) {
                if (err) *err = ".gnu_debugdata section out of bounds";
                return false;
            }
            std::vector<uint8_t> mini_elf;
            if (!DecompressXz(elf_data + s.sh_offset, static_cast<size_t>(s.sh_size), &mini_elf, err)) {
                return false;
            }
            return ParseMiniElfSymtab(mini_elf.data(), mini_elf.size(), wanted_names, out, err);
        }
    }

    if (err) *err = ".gnu_debugdata section not found in ELF";
    return false;
}

bool LoadDebugDataSymbolsFromFile(
    const std::string& file_path,
    uint64_t elf_file_offset,
    const std::unordered_set<std::string>& wanted_names,
    SymbolMap* out,
    std::string* err) {
    std::ifstream ifs(file_path, std::ios::binary);
    if (!ifs.is_open()) {
        if (err) *err = "Failed to open ELF file: " + file_path;
        return false;
    }

    auto read_exact_at = [&](uint64_t rel_off, void* dst, size_t len) -> bool {
        ifs.clear();
        ifs.seekg(static_cast<std::streamoff>(elf_file_offset + rel_off), std::ios::beg);
        if (!ifs.good()) return false;
        ifs.read(static_cast<char*>(dst), static_cast<std::streamsize>(len));
        return static_cast<size_t>(ifs.gcount()) == len;
    };

    Elf64Ehdr ehdr {};
    if (!read_exact_at(0, &ehdr, sizeof(ehdr))) {
        if (err) *err = "Failed to read ELF header from " + file_path;
        return false;
    }
    if (!ValidateElf64Header(ehdr, err)) {
        return false;
    }

    if (ehdr.e_shnum > 4096 || ehdr.e_shentsize > 1024) {
        if (err) *err = "Implausible ELF section header count/size";
        return false;
    }

    std::vector<uint8_t> sh_buf(static_cast<size_t>(ehdr.e_shnum) * ehdr.e_shentsize);
    if (!read_exact_at(ehdr.e_shoff, sh_buf.data(), sh_buf.size())) {
        if (err) *err = "Failed to read ELF section headers";
        return false;
    }

    auto get_shdr = [&](uint16_t idx) -> Elf64Shdr {
        Elf64Shdr s {};
        std::memcpy(&s, sh_buf.data() + static_cast<size_t>(idx) * ehdr.e_shentsize, sizeof(s));
        return s;
    };

    const Elf64Shdr shstr = get_shdr(ehdr.e_shstrndx);
    if (shstr.sh_size == 0 || shstr.sh_size > 1024u * 1024u) {
        if (err) *err = "Invalid .shstrtab size";
        return false;
    }
    std::vector<char> shstr_buf(static_cast<size_t>(shstr.sh_size));
    if (!read_exact_at(shstr.sh_offset, shstr_buf.data(), shstr_buf.size())) {
        if (err) *err = "Failed to read .shstrtab";
        return false;
    }

    for (uint16_t i = 0; i < ehdr.e_shnum; ++i) {
        Elf64Shdr s = get_shdr(i);
        if (s.sh_name >= shstr_buf.size()) continue;
        const char* name_ptr = shstr_buf.data() + s.sh_name;
        const void* nul = std::memchr(name_ptr, '\0', shstr_buf.size() - s.sh_name);
        if (!nul) continue;
        if (std::string(name_ptr, static_cast<const char*>(nul) - name_ptr) == ".gnu_debugdata") {
            if (s.sh_size == 0 || s.sh_size > 32u * 1024u * 1024u) {
                if (err) *err = "Invalid .gnu_debugdata size";
                return false;
            }
            std::vector<uint8_t> xz_bytes(static_cast<size_t>(s.sh_size));
            if (!read_exact_at(s.sh_offset, xz_bytes.data(), xz_bytes.size())) {
                if (err) *err = "Failed to read .gnu_debugdata bytes";
                return false;
            }
            std::vector<uint8_t> mini_elf;
            if (!DecompressXz(xz_bytes.data(), xz_bytes.size(), &mini_elf, err)) {
                return false;
            }
            return ParseMiniElfSymtab(mini_elf.data(), mini_elf.size(), wanted_names, out, err);
        }
    }

    if (err) *err = ".gnu_debugdata section not found";
    return false;
}

bool ReadElfBytesAtVaddrFromFile(
    const std::string& file_path,
    uint64_t elf_file_offset,
    uint64_t vaddr,
    void* dst,
    size_t len) {
    if (!dst || len == 0) return false;
    std::ifstream ifs(file_path, std::ios::binary);
    if (!ifs.is_open()) return false;

    auto read_exact_at = [&](uint64_t rel_off, void* buf, size_t n) -> bool {
        ifs.clear();
        ifs.seekg(static_cast<std::streamoff>(elf_file_offset + rel_off), std::ios::beg);
        if (!ifs.good()) return false;
        ifs.read(static_cast<char*>(buf), static_cast<std::streamsize>(n));
        return static_cast<size_t>(ifs.gcount()) == n;
    };

    Elf64Ehdr ehdr {};
    if (!read_exact_at(0, &ehdr, sizeof(ehdr))) return false;
    if (ehdr.e_ident[0] != 0x7f || ehdr.e_ident[1] != 'E' ||
        ehdr.e_ident[2] != 'L' || ehdr.e_ident[3] != 'F') {
        return false;
    }
    if (ehdr.e_phoff == 0 || ehdr.e_phnum == 0 || ehdr.e_phnum > 128 ||
        ehdr.e_phentsize < sizeof(Elf64Phdr) || ehdr.e_phentsize > 512) {
        return false;
    }

    std::vector<uint8_t> ph_buf(static_cast<size_t>(ehdr.e_phnum) * ehdr.e_phentsize);
    if (!read_exact_at(ehdr.e_phoff, ph_buf.data(), ph_buf.size())) return false;

    for (uint16_t i = 0; i < ehdr.e_phnum; ++i) {
        Elf64Phdr ph {};
        std::memcpy(&ph, ph_buf.data() + static_cast<size_t>(i) * ehdr.e_phentsize, sizeof(ph));
        if (ph.p_type != kPtLoad) continue;
        if (vaddr >= ph.p_vaddr && vaddr <= ph.p_vaddr + ph.p_filesz &&
            len <= (ph.p_vaddr + ph.p_filesz) - vaddr) {
            const uint64_t file_rel = ph.p_offset + (vaddr - ph.p_vaddr);
            return read_exact_at(file_rel, dst, len);
        }
    }
    return false;
}

bool ParseElfLoadSegments(
    const uint8_t* elf_base,
    size_t elf_size,
    std::vector<ElfSegment>* out) {
    if (!elf_base || !out || elf_size < sizeof(Elf64Ehdr)) return false;
    out->clear();

    Elf64Ehdr ehdr {};
    std::memcpy(&ehdr, elf_base, sizeof(ehdr));
    if (ehdr.e_ident[0] != 0x7f || ehdr.e_ident[1] != 'E' ||
        ehdr.e_ident[2] != 'L' || ehdr.e_ident[3] != 'F') {
        return false;
    }
    if (ehdr.e_phoff == 0 || ehdr.e_phnum == 0 || ehdr.e_phnum > 128 ||
        ehdr.e_phentsize < sizeof(Elf64Phdr) || ehdr.e_phentsize > 512) {
        return false;
    }
    const uint64_t ph_bytes = static_cast<uint64_t>(ehdr.e_phnum) * ehdr.e_phentsize;
    if (ehdr.e_phoff > elf_size || ph_bytes > elf_size - ehdr.e_phoff) {
        return false;
    }

    constexpr uint32_t kPfX = 1u;
    constexpr uint32_t kPfW = 2u;
    constexpr uint32_t kPfR = 4u;

    for (uint16_t i = 0; i < ehdr.e_phnum; ++i) {
        Elf64Phdr ph {};
        std::memcpy(&ph, elf_base + ehdr.e_phoff + static_cast<uint64_t>(i) * ehdr.e_phentsize, sizeof(ph));
        if (ph.p_type != kPtLoad) continue;
        ElfSegment seg {};
        seg.vaddr = ph.p_vaddr;
        seg.memsz = ph.p_memsz;
        seg.filesz = ph.p_filesz;
        seg.file_offset = ph.p_offset;
        seg.readable = (ph.p_flags & kPfR) != 0;
        seg.writable = (ph.p_flags & kPfW) != 0;
        seg.executable = (ph.p_flags & kPfX) != 0;
        out->push_back(seg);
    }
    return !out->empty();
}

}  // namespace bigfolder
