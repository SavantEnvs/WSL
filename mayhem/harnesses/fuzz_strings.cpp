// Fuzzes the shared string parsers in src/shared/inc/stringshared.h that config, hostname and CLI
// handling feed with user-controlled text: CSV split/join, GUID, MAC address, memory size, bool,
// shell unescaping, hostname cleaning and multi-separator split. The first byte picks the parser.
#include "common.h"
#include <filesystem>
#include "stringshared.h"

using namespace wsl::shared::string;

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
    {
        return -1;
    }

    const uint8_t selector = data[0];
    std::string input(reinterpret_cast<const char*>(data + 1), size - 1);

    try
    {
        switch (selector % 9)
        {
        case 0:
        {
            auto fields = SplitCsvFields(input);
            if (fields.has_value())
            {
                auto joined = JoinCsvFields(fields.value());
                auto again = SplitCsvFields(joined);
                if (!again.has_value() || again.value() != fields.value())
                {
                    abort(); // JoinCsvFields documents that its output parses back to the same fields.
                }
            }
            break;
        }
        case 1:
        {
            auto guid = ToGuid(input);
            (void)guid;
            auto guid2 = ToGuid(input.c_str());
            (void)guid2;
            break;
        }
        case 2:
        {
            auto mac = ParseMacAddressNoThrow(input);
            (void)mac;
            if (input.size() > 1)
            {
                auto mac2 = ParseMacAddressNoThrow(input.substr(1), input[0]);
                (void)mac2;
            }
            break;
        }
        case 3:
        {
            auto value = ParseMemorySize(input.c_str());
            (void)value;
            break;
        }
        case 4:
        {
            auto value = ParseBool(input.c_str(), (selector & 0x10) != 0);
            (void)value;
            break;
        }
        case 5:
        {
            auto value = UnescapeShell(input);
            (void)value;
            break;
        }
        case 6:
        {
            auto value = CleanHostname(input);
            (void)value;
            break;
        }
        case 7:
        {
            auto pos = input.find('\0');
            std::string separators = pos == std::string::npos ? std::string(",;") : input.substr(0, pos);
            std::string rest = pos == std::string::npos ? input : input.substr(pos + 1);
            auto parts = SplitByMultipleSeparators(rest, separators);
            (void)parts;
            break;
        }
        case 8:
        {
            auto mac = ParseMacAddress(input);
            (void)mac;
            break;
        }
        }
    }
    catch (...)
    {
        // The throwing variants report invalid input with an exception.
    }

    return 0;
}
