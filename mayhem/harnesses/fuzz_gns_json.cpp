// Fuzzes the JSON decoding of the GNS (guest network service) messages the Windows host sends to
// init: wsl::shared::FromJson<T>() (src/shared/inc/JsonUtils.h) over the hns_schema.h types that
// GnsEngine::ProcessNextMessage decodes, plus the ToJson round trip. The first byte picks the type.
#include "common.h"
#include <filesystem>
#include "stringshared.h"
#include "hns_schema.h"

using namespace wsl::shared;

namespace {
template <typename T>
void Decode(const char* json)
{
    T value = FromJson<T>(json);
    auto text = ToJson(value);
    (void)text;
}

template <typename T>
void DecodeOnly(const char* json)
{
    T value = FromJson<T>(json);
    (void)value;
}
} // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 1)
    {
        return -1;
    }

    const uint8_t selector = data[0];
    // FromJson(const char*) takes a NUL-terminated string (payload->Json.c_str() in GnsEngine).
    std::string json(reinterpret_cast<const char*>(data + 1), size - 1);

    try
    {
        switch (selector % 8)
        {
        case 0:
            Decode<hns::HNSEndpoint>(json.c_str());
            break;
        case 1:
            Decode<hns::VmNicCreatedNotification>(json.c_str());
            break;
        case 2:
            DecodeOnly<hns::CreateDeviceRequest>(json.c_str());
            break;
        case 3:
            DecodeOnly<hns::ModifyGuestEndpointSettingRequest<hns::NetworkInterface>>(json.c_str());
            break;
        case 4:
            Decode<hns::LoopbackRoutesRequest>(json.c_str());
            break;
        case 5:
            Decode<hns::InitialIpConfigurationNotification>(json.c_str());
            break;
        case 6:
            Decode<hns::InterfaceNetFilterRequest>(json.c_str());
            break;
        case 7:
            Decode<hns::HNSNetwork>(json.c_str());
            break;
        }
    }
    catch (...)
    {
        // Invalid JSON is reported by throwing (THROW_ERRNO(EINVAL)).
    }

    return 0;
}
