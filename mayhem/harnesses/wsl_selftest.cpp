// Known-answer self test of the parsers the fuzz targets reach (built with normal flags by
// build.sh, run by test.sh, which compares every printed line against mayhem/selftest.expected).
// Upstream's own tests are Windows-only (TAEF) or need a running WSL instance.
#include "common.h"
#include <sys/mman.h>
#include <filesystem>
#include "configfile.h"
#include "mountutilcpp.h"
#include "stringshared.h"
#include "hns_schema.h"

using namespace wsl::shared;

namespace {
FILE* MemFile(const std::string& content)
{
    int fd = memfd_create("selftest", MFD_CLOEXEC);
    if (fd < 0 || write(fd, content.data(), content.size()) != (ssize_t)content.size())
    {
        abort();
    }
    lseek(fd, 0, SEEK_SET);
    return fdopen(fd, "r");
}

std::string W(const std::wstring& s)
{
    return string::WideToMultiByte(s);
}

void ConfigTest()
{
    bool autoMount = true, systemd = false;
    int umask = 022;
    std::string root = "/mnt/", hostname;
    uint64_t memory = 0;
    enum class V { v1, v2 } cgroup = V::v2;
    std::vector<ConfigKey> keys = {
        ConfigKey("automount.enabled", autoMount),
        ConfigKey("automount.root", root),
        ConfigKey("automount.cgroups", {{"v1", V::v1}, {"v2", V::v2}}, cgroup, nullptr),
        ConfigKey("filesystem.umask", umask),
        ConfigKey("network.hostname", hostname),
        ConfigKey("boot.systemd", systemd),
        ConfigKey("wsl2.memory", MemoryString(memory)),
    };
    FILE* f = MemFile("# comment\n[automount]\nenabled = false\nroot=\"/win dows/\"\ncgroups=v1\n[filesystem]\numask=0077\n"
                      "[network]\nhostname=box # trailing\n[boot]\nsystemd=true\n[wsl2]\nmemory=4GB\n");
    int rc = ParseConfigFile(keys, f, CFG_SKIP_UNKNOWN_VALUES, L"selftest.conf");
    fclose(f);
    printf("config.rc=%d\n", rc);
    printf("config.automount=%d\n", autoMount);
    printf("config.root=%s\n", root.c_str());
    printf("config.cgroup=%d\n", (int)cgroup);
    printf("config.umask=%o\n", umask);
    printf("config.hostname=%s\n", hostname.c_str());
    printf("config.systemd=%d\n", systemd);
    printf("config.memory=%llu\n", (unsigned long long)memory);
}

void MountTest()
{
    char line[] = "36 35 98:0 /mnt1 /mnt/with\\040space rw,noatime master:1 - ext3 /dev/root rw,errors=continue";
    MOUNT_ENTRY e{};
    int rc = MountParseMountInfoLine(line, &e);
    printf("mountinfo.rc=%d\n", rc);
    printf("mountinfo.ids=%d,%d\n", e.Id, e.ParentId);
    printf("mountinfo.root=%s\n", e.Root ? e.Root : "(null)");
    printf("mountinfo.mountpoint=%s\n", e.MountPoint ? e.MountPoint : "(null)");
    printf("mountinfo.fstype=%s\n", e.FileSystemType ? e.FileSystemType : "(null)");
    printf("mountinfo.source=%s\n", e.Source ? e.Source : "(null)");
    printf("mountinfo.super=%s\n", e.SuperOptions ? e.SuperOptions : "(null)");
    auto parsed = mountutil::MountParseFlags("ro,nosuid,noatime,uid=1000,nofail,metadata");
    printf("mountflags.flags=%#x\n", parsed.MountFlags);
    printf("mountflags.options=%s\n", parsed.StringOptions.c_str());
    printf("mountflags.nofail=%d\n", parsed.NoFail);
}

void StringTest()
{
    auto mem = string::ParseMemorySize("512MB");
    printf("memsize=%llu\n", (unsigned long long)mem.value_or(0));
    auto guid = string::ToGuid(std::string("{6b8a3e1c-0d2f-4a5b-9c7d-1e2f3a4b5c6d}"));
    printf("guid=%s\n", guid.has_value() ? string::GuidToString<char>(guid.value()).c_str() : "none");
    auto mac = string::ParseMacAddressNoThrow(std::string("00:15:5d:01:02:0a"));
    printf("mac=%s\n", mac.has_value() ? string::FormatMacAddress(mac.value(), '-').c_str() : "none");
    auto csv = string::SplitCsvFields(std::string("a,\"b,c\",\"d\"\"e\""));
    std::string joined;
    for (auto& f : csv.value_or(std::vector<std::string>{}))
    {
        joined += "[" + f + "]";
    }
    printf("csv=%s\n", joined.c_str());
    printf("unescape=%s\n", string::UnescapeShell(std::string("a\\ b 'c d' \"e\\\"f\"")).c_str());
    printf("hostname=%s\n", string::CleanHostname("My_Host.Name!").c_str());
    auto b = string::ParseBool("TRUE");
    printf("bool=%d\n", b.has_value() ? (int)b.value() : -1);
}

void JsonTest()
{
    auto r = FromJson<hns::LoopbackRoutesRequest>(
        R"({"operation":"Remove","targetDeviceName":"eth0","family":10,"ipAddress":"fe80::1"})");
    printf("json.loopback=%d,%s,%u,%s\n", (int)r.operation, W(r.targetDeviceName).c_str(), r.family, W(r.ipAddress).c_str());
    printf("json.roundtrip=%s\n", ToJson(r).c_str());
    try
    {
        FromJson<hns::VmNicCreatedNotification>("{bad json");
        printf("json.invalid=accepted\n");
    }
    catch (...)
    {
        printf("json.invalid=rejected\n");
    }
}
} // namespace

int main()
{
    ConfigTest();
    MountTest();
    StringTest();
    JsonTest();
    return 0;
}
