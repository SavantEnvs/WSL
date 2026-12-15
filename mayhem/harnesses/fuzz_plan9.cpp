// Fuzzes the 9P2000.L / 9P2000.W file server (src/linux/plan9) the way init runs it
// (src/linux/init/plan9.cpp): p9fs::CreateFileSystem() on a listening socket, AddShare(), Resume();
// a client connects and sends the input as its byte stream. That reaches the connection loop
// (p9lx/p9io/p9scheduler), p9handler.cpp (every T-message), p9file.cpp, p9fid, p9readdir, p9xattr
// and the SpanReader/SpanWriter protocol helpers.
//
// Input: the raw client byte stream (9P frames `size[4] type[1] tag[2] ...`). Every input gets its
// own server and its own share: a fresh scratch directory under $TMPDIR holding a file, a
// subdirectory and a symlink, removed afterwards. (HandlerFactory::CreateHandler() is not used: its
// unique_ptr<IHandler> deletes a Handler through IHandler, which has no virtual destructor, so ASan
// reports new-delete-type-mismatch on every input.)
#include "precomp.h"
#include "p9fs.h"
#include "p9platform.h"
#include <ftw.h>
#include <poll.h>
#include <pthread.h>

namespace {

int RemoveEntry(const char* path, const struct stat*, int, struct FTW*)
{
    // Restore write permission first so a chmod'ed directory can still be emptied.
    chmod(path, 0700);
    remove(path);
    return 0;
}

// The server's work runs on p9fs's static thread pool (p9lx.cpp, g_ThreadPool), whose idle workers
// wait up to ThreadPoolTimeout (10 s) on a condition variable before they exit. At process exit the
// pool's destructor destroys that condition variable, and glibc's pthread_cond_destroy blocks until
// every waiter is gone, so each process took 10 s to exit: as long as the Mayhemfile `timeout:`, so
// Mayhem's coverage collection (one process per test case) timed out on every input and recorded 0
// edges. (init never exits, so upstream never hits this.) Before the pool is destroyed, hand its
// workers, through the pool's own CreateWorkItem(), work items that end their thread.
//
// The items go one at a time, each waited for until a worker has taken it, so no worker is still
// starting or touching the pool when its destructor runs. The pool gives an item to an idle worker
// when it has one and only starts a new thread when none is idle, so hardware_concurrency() items
// (the pool's own thread cap) retire every idle worker and never wait on a full pool.
std::mutex g_retireLock;
std::condition_variable g_retired;
unsigned g_retiredCount = 0;

void RetireIdleWorkers()
{
    const unsigned workers = std::max(1u, std::thread::hardware_concurrency());
    for (unsigned i = 1; i <= workers; ++i)
    {
        p9fs::CreateWorkItem([] {
            {
                std::lock_guard<std::mutex> lock{g_retireLock};
                g_retiredCount++;
            }
            g_retired.notify_all();
            pthread_exit(nullptr);
        })->Submit();

        std::unique_lock<std::mutex> lock{g_retireLock};
        g_retired.wait(lock, [&] { return g_retiredCount >= i; });
    }
}

std::string MakeShare()
{
    const char* tmp = getenv("TMPDIR");
    std::string dir = std::string(tmp != nullptr && *tmp != '\0' ? tmp : "/tmp") + "/wslp9-XXXXXX";
    if (mkdtemp(dir.data()) == nullptr)
    {
        return {};
    }

    int fd = open((dir + "/file.txt").c_str(), O_CREAT | O_WRONLY | O_CLOEXEC, 0644);
    if (fd >= 0)
    {
        (void)!write(fd, "hello 9p\n", 9);
        close(fd);
    }
    mkdir((dir + "/dir").c_str(), 0755);
    (void)!symlink("file.txt", (dir + "/link").c_str());
    return dir;
}

void Session(const std::string& dir, const uint8_t* data, size_t size)
{
    int rootFd = open(dir.c_str(), O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (rootFd < 0)
    {
        return;
    }

    // Abstract unix socket, unique per process and input; nothing touches the file system.
    static unsigned counter = 0;
    sockaddr_un address{};
    address.sun_family = AF_UNIX;
    int len = snprintf(address.sun_path + 1, sizeof(address.sun_path) - 1, "wslp9fuzz-%d-%u", getpid(), counter++);
    socklen_t addressLength = offsetof(sockaddr_un, sun_path) + 1 + len;

    int server = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if (server < 0 || bind(server, reinterpret_cast<sockaddr*>(&address), addressLength) < 0)
    {
        if (server >= 0)
        {
            close(server);
        }
        close(rootFd);
        return;
    }

    auto fileSystem = p9fs::CreateFileSystem(server);
    fileSystem->AddShare("", rootFd);
    fileSystem->Resume();

    int client = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (client >= 0 && connect(client, reinterpret_cast<sockaddr*>(&address), addressLength) == 0)
    {
        // Send the stream and read every response until the server closes the connection; reads and
        // writes are interleaved so neither side blocks on a full socket buffer.
        size_t written = 0;
        std::vector<char> buffer(65536);
        if (size == 0)
        {
            shutdown(client, SHUT_WR);
        }
        for (;;)
        {
            pollfd pfd{client, static_cast<short>(POLLIN | (written < size ? POLLOUT : 0)), 0};
            if (poll(&pfd, 1, -1) < 0)
            {
                break;
            }
            if (pfd.revents & POLLIN)
            {
                ssize_t n = read(client, buffer.data(), buffer.size());
                if (n <= 0)
                {
                    break;
                }
            }
            if (written < size && (pfd.revents & POLLOUT))
            {
                ssize_t n = send(client, data + written, size - written, MSG_NOSIGNAL | MSG_DONTWAIT);
                if (n > 0)
                {
                    written += n;
                }
                if (n < 0 && errno != EAGAIN)
                {
                    written = size;
                }
                if (written == size)
                {
                    shutdown(client, SHUT_WR);
                }
            }
            if (pfd.revents & (POLLHUP | POLLERR) && !(pfd.revents & POLLIN))
            {
                break;
            }
        }
    }

    if (client >= 0)
    {
        close(client);
    }

    // Shut down the way init does (StopPlan9Server, src/linux/init/plan9.cpp): cancel and wait for
    // the server task, then close the listening socket.
    fileSystem->Pause();
    fileSystem->Teardown();
    fileSystem.reset();
}

} // namespace

extern "C" int LLVMFuzzerInitialize(int*, char***)
{
    // Registered after g_ThreadPool's static constructor, so it runs before the pool's destructor.
    atexit(RetireIdleWorkers);
    return 0;
}

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size)
{
    const std::string dir = MakeShare();
    if (dir.empty())
    {
        return 0;
    }

    Session(dir, data, size);

    nftw(dir.c_str(), RemoveEntry, 16, FTW_DEPTH | FTW_PHYS);
    return 0;
}
