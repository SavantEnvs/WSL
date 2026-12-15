// Fuzzes the wsl.conf / .wslconfig INI parser: ParseConfigFile() from src/shared/configfile, with a
// key set covering every ConfigKey value type (bool, int, string, wstring, memory size, enum,
// optional string, custom callback), mirroring the keys init registers in WslDistributionConfig.cpp.
#include "common.h"
#include <sys/mman.h>
#include <filesystem>
#include "configfile.h"

namespace {
enum class CGroupVersion
{
    v1,
    v2
};
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
    {
        return -1;
    }

    // First byte: parse flags; the rest is the file content.
    int flags = 0;
    if (data[0] & 1)
    {
        flags |= CFG_SKIP_INVALID_LINES;
    }
    if (data[0] & 2)
    {
        flags |= CFG_SKIP_UNKNOWN_VALUES;
    }
    const bool collectOutput = (data[0] & 4) != 0;
    data++;
    size--;

    bool autoMount = true, mountFsTab = true, interop = true, systemd = false;
    int umask = 022, initTimeout = 10000;
    std::string root = "/mnt/", options, hostname, user, command;
    std::wstring wideValue;
    uint64_t memory = 0;
    std::optional<std::string> optString;
    CGroupVersion cgroup = CGroupVersion::v2;
    std::string callbackSeen;
    ConfigKeyPresence presence = ConfigKeyPresence::Absent;

    std::vector<ConfigKey> keys = {
        ConfigKey("automount.enabled", autoMount, &presence),
        ConfigKey("automount.root", root),
        ConfigKey("automount.options", options),
        ConfigKey("automount.mountFsTab", mountFsTab),
        ConfigKey("automount.cgroups", {{"v1", CGroupVersion::v1}, {"v2", CGroupVersion::v2}}, cgroup, nullptr),
        ConfigKey("filesystem.umask", umask),
        ConfigKey({"interop.enabled", "interop.enable"}, interop),
        ConfigKey("network.hostname", hostname),
        ConfigKey("user.default", user),
        ConfigKey("boot.command", command),
        ConfigKey("boot.systemd", systemd),
        ConfigKey("boot.initTimeout", initTimeout),
        ConfigKey("wsl2.memory", MemoryString(memory)),
        ConfigKey("wsl2.kernelCommandLine", wideValue),
        ConfigKey("experimental.name", optString),
        ConfigKey("general.callback", [&](const char* name, const char* value, const wchar_t*, unsigned long) {
            callbackSeen = std::string(name) + "=" + value;
        }),
    };

    // A real file stream: the parser reads with fgetwc(), which glibc's fmemopen() streams (built on
    // fopencookie, with no wide-character state) do not support.
    int fd = memfd_create("wsl.conf", MFD_CLOEXEC);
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
    lseek(fd, 0, SEEK_SET);
    FILE* file = fdopen(fd, "r");
    if (file == nullptr)
    {
        close(fd);
        return 0;
    }

    try
    {
        wil::ScopedWarningsCollector warnings;
        if (collectOutput)
        {
            std::wstring output;
            ParseConfigFile(keys, file, flags, L"/fuzz/wsl.conf", output, ConfigKey("automount.root", root), true);
        }
        else
        {
            ParseConfigFile(keys, file, flags, L"/fuzz/wsl.conf");
        }
        (void)wil::ScopedWarningsCollector::ConsumeWarnings();
    }
    catch (...)
    {
        // Invalid configuration is reported by throwing (THROW_HR_WITH_USER_ERROR).
    }

    fclose(file);
    return 0;
}
