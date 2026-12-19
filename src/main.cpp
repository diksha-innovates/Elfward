#include <exception>
#include <iostream>
#include <string>

#include "elfward/checks.hpp"
#include "elfward/elf.hpp"

#ifndef ELFWARD_VERSION
#define ELFWARD_VERSION "0.0.0"
#endif

namespace {

void usage(std::ostream& os) {
    os << "elfward " << ELFWARD_VERSION << " - check ELF64 binaries for hardening flags\n\n"
       << "usage:\n"
       << "  elfward check <file ...>   report PIE and NX for each file\n"
       << "  elfward version\n\n"
       << "exit codes: 0 all protections present, 1 something is missing, 2 usage or parse error\n";
}

int cmd_check(int count, char** paths) {
    bool weak = false;
    bool errors = false;
    for (int i = 0; i < count; ++i) {
        const std::string path = paths[i];
        try {
            const elfward::ElfFile elf = elfward::parse_elf_file(path);
            const elfward::Pie pie = elfward::check_pie(elf);
            const elfward::Nx nx = elfward::check_nx(elf);
            std::cout << path << "\n"
                      << "  PIE  " << elfward::to_string(pie) << "\n"
                      << "  NX   " << elfward::to_string(nx) << "\n";
            weak = weak || elfward::is_weak(pie) || elfward::is_weak(nx);
        } catch (const std::exception& e) {
            std::cerr << "elfward: " << path << ": " << e.what() << "\n";
            errors = true;
        }
    }
    return errors ? 2 : (weak ? 1 : 0);
}

}  // namespace

int main(int argc, char** argv) {
    const std::string cmd = argc > 1 ? argv[1] : "";
    if (cmd == "check" && argc > 2) return cmd_check(argc - 2, argv + 2);
    if (cmd == "version") {
        std::cout << ELFWARD_VERSION << "\n";
        return 0;
    }
    if (cmd == "help" || cmd == "--help" || cmd == "-h") {
        usage(std::cout);
        return 0;
    }
    usage(std::cerr);
    return 2;
}
