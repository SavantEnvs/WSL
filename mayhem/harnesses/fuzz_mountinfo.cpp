// Fuzzes the mountinfo parser (src/linux/mountutil/mountutil.c: MountEnumCreateEx/MountEnumNext,
// the same reader init uses on /proc/self/mountinfo) and the mount option-string parser
// (mountflags.cpp: mountutil::MountParseFlags). The input is served from an in-memory file.
#include "common.h"
#include <sys/mman.h>
#include <string_view>
#include "mountutilcpp.h"

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    int fd = memfd_create("mountinfo", MFD_CLOEXEC);
    if (fd < 0)
    {
        return 0;
    }

    size_t written = 0;
    while (written < size)
    {
        ssize_t n = write(fd, data + written, size - written);
        if (n <= 0)
        {
            close(fd);
            return 0;
        }
        written += n;
    }

    char path[64];
    snprintf(path, sizeof(path), "/proc/self/fd/%d", fd);

    MOUNT_ENUM mountEnum{};
    if (MountEnumCreateEx(&mountEnum, path) >= 0)
    {
        size_t total = 0;
        while (MountEnumNext(&mountEnum) >= 0)
        {
            const MOUNT_ENTRY& e = mountEnum.Current;
            total += strlen(e.Root) + strlen(e.MountPoint) + strlen(e.MountOptions) + strlen(e.FileSystemType) +
                     strlen(e.Source) + strlen(e.SuperOptions);
        }
        (void)total;
        MountEnumFree(&mountEnum);
    }

    close(fd);

    try
    {
        auto parsed = mountutil::MountParseFlags(std::string_view(reinterpret_cast<const char*>(data), size));
        (void)parsed;
    }
    catch (...)
    {
    }

    return 0;
}
