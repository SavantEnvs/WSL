// Fuzzes the host <-> guest message channel as init receives it: wsl::shared::SocketChannel::
// ReceiveMessageOrClosed<T>() (src/shared/inc/SocketChannel.h) over a socketpair. That covers
// socketshared.h RecvMessage framing, the header / sequence / transaction checks, the
// variable-length string validation of each message type and every message's PrettyPrint()
// (prettyprintshared.h STRING_FIELD / STRING_ARRAY_FIELD / BUFFER_FIELD), which init runs on
// every received message when socket logging is on.
//
// Input: byte 0 picks the expected message type, byte 1 the channel mode; the rest is the raw byte
// stream the peer (the Windows host) writes to the socket.
#include "common.h"
#include <filesystem>
#include "SocketChannel.h"

namespace {

using Channel = wsl::shared::SocketChannel;

template <typename T>
void ReceiveAll(Channel& channel, uint32_t step)
{
    for (int i = 0; i < 64; i++)
    {
        auto [message, span] = channel.ReceiveMessageOrClosed<T>(wsl::shared::DefaultSocketTimeout, step, 0);
        if (message == nullptr)
        {
            return;
        }
    }
}

} // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    // Socket logging is what makes init PrettyPrint every received message (normally switched on
    // by WSL_SOCKET_LOG on the kernel command line). Set once; never changed per input.
    g_EnableSocketLogging = true;
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    if (size < 2)
    {
        return -1;
    }

    const uint8_t selector = data[0];
    const uint8_t mode = data[1];
    data += 2;
    size -= 2;

    int fds[2];
    if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, fds) < 0)
    {
        return 0;
    }

    // The stream is written up front; whatever exceeds the socket buffer is dropped (the buffer
    // size is fixed, so the result still depends only on the input).
    fcntl(fds[1], F_SETFL, O_NONBLOCK);
    size_t written = 0;
    while (written < size)
    {
        ssize_t n = send(fds[1], data + written, size - written, MSG_NOSIGNAL);
        if (n <= 0)
        {
            break;
        }
        written += n;
    }
    close(fds[1]);

    Channel channel{wil::unique_fd{fds[0]}, "fuzz"};
    if (mode & 1)
    {
        channel.IgnoreSequenceNumbers();
    }

    const uint32_t step = (mode & 2) ? static_cast<uint32_t>(TRANSACTION_STEP::REQUEST) : static_cast<uint32_t>(TRANSACTION_STEP::NONE);

    try
    {
        switch (selector % 20)
        {
        case 0:
            ReceiveAll<MESSAGE_HEADER>(channel, step);
            break;
        case 1:
            ReceiveAll<LX_INIT_CREATE_NT_PROCESS_UTILITY_VM>(channel, step);
            break;
        case 2:
            ReceiveAll<LX_INIT_CONFIGURATION_INFORMATION>(channel, step);
            break;
        case 3:
            ReceiveAll<LX_MINI_INIT_MESSAGE>(channel, step);
            break;
        case 4:
            ReceiveAll<LX_MINI_INIT_MOUNT_MESSAGE>(channel, step);
            break;
        case 5:
            ReceiveAll<LX_MINI_INIT_EARLY_CONFIG_MESSAGE>(channel, step);
            break;
        case 6:
            ReceiveAll<LX_INIT_TIMEZONE_INFORMATION>(channel, step);
            break;
        case 7:
            ReceiveAll<LX_INIT_NETWORK_INFORMATION>(channel, step);
            break;
        case 8:
            ReceiveAll<LX_INIT_ADD_VIRTIOFS_SHARE_MESSAGE>(channel, step);
            break;
        case 9:
            ReceiveAll<LX_INIT_REMOUNT_VIRTIOFS_SHARE_MESSAGE>(channel, step);
            break;
        case 10:
            ReceiveAll<LX_GNS_JSON_MESSAGE>(channel, step);
            break;
        case 11:
            ReceiveAll<LX_MINI_INIT_CREATE_INSTANCE_RESULT>(channel, step);
            break;
        case 12:
            ReceiveAll<LX_MINI_INIT_IMPORT_RESULT>(channel, step);
            break;
        case 13:
            ReceiveAll<LX_MINI_INIT_MOUNT_FOLDER_MESSAGE>(channel, step);
            break;
        case 14:
            ReceiveAll<CREATE_PROCESS_MESSAGE>(channel, step);
            break;
        case 15:
            ReceiveAll<WSLC_EXEC>(channel, step);
            break;
        case 16:
            ReceiveAll<WSLC_MOUNT>(channel, step);
            break;
        case 17:
            ReceiveAll<WSLC_READ_FILE>(channel, step);
            break;
        case 18:
            ReceiveAll<WSLC_LISTDIR_RESULT>(channel, step);
            break;
        case 19:
            ReceiveAll<LX_INIT_CREATE_NT_PROCESS>(channel, step);
            break;
        }
    }
    catch (...)
    {
        // Malformed messages are rejected by throwing (THROW_ERRNO(EINVAL)).
    }

    return 0;
}
