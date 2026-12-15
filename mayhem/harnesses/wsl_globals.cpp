// Process globals that the WSL Linux sources declare `extern` and that upstream defines in
// src/linux/init/main.cpp and util.cpp. Those two files carry init's whole PID-1 runtime (and need
// the proprietary lxbusapi.h), so the harnesses define just these variables. Logs go to /dev/null,
// opened once at startup and never changed per input.
#include "common.h"
#include <optional>
#include <sys/prctl.h>
#include <sstream>

int g_LogFd = -1;
int g_TelemetryFd = -1;
thread_local std::string g_threadName;
struct sigaction g_SavedSignalActions[_NSIG];
std::optional<bool> g_EnableSocketLogging;
thread_local std::optional<std::stringstream> wil::ScopedWarningsCollector::g_collectedWarnings;

namespace {
struct OpenLog
{
    OpenLog()
    {
        g_LogFd = open("/dev/null", O_WRONLY | O_CLOEXEC);
    }
} g_openLog;
} // namespace

// SocketChannel::LoggingEnabled() references util.cpp's UtilReadFileContent() to read
// /proc/cmdline, but only when g_EnableSocketLogging is unset; the socket-channel harness sets it
// before the first input, so this is never called. util.cpp itself is not linkable here (see top).
std::string UtilReadFileContent(std::string_view)
{
    abort();
}

// DnsServer::ServerLoop() names its thread through util.cpp's UtilSetThreadName(); this does what
// that function does (src/linux/init/util.cpp).
void UtilSetThreadName(const char* Name)
{
    g_threadName = Name;
    prctl(PR_SET_NAME, reinterpret_cast<unsigned long>(Name), 0, 0, 0);
}
