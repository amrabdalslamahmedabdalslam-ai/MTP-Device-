#include <amr/root_bridge.hpp>

#include <sys/wait.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <utility>
#include <vector>

namespace amr {

namespace {

struct PipePair {
    int read_fd = -1;
    int write_fd = -1;
    void close_write() { if (write_fd >= 0) { ::close(write_fd); write_fd = -1; } }
    void close_read()  { if (read_fd  >= 0) { ::close(read_fd);  read_fd  = -1; } }
    void close_all()   { close_write(); close_read(); }
};

bool make_pipe(PipePair& p) {
    int fds[2];
    if (::pipe(fds) != 0) return false;
    p.read_fd = fds[0];
    p.write_fd = fds[1];
    return true;
}

std::string read_all(int fd) {
    std::string out;
    char buf[4096];
    ssize_t n;
    while ((n = ::read(fd, buf, sizeof(buf))) > 0) {
        out.append(buf, static_cast<size_t>(n));
    }
    return out;
}

ExecResult run_with_su(const std::vector<std::string>& su_args) {
    PipePair out_p, err_p;
    if (!make_pipe(out_p) || !make_pipe(err_p)) {
        ExecResult r;
        r.exit_code = -1;
        r.stderr_data = "pipe() failed";
        return r;
    }

    pid_t pid = ::fork();
    if (pid < 0) {
        ExecResult r;
        r.exit_code = -1;
        r.stderr_data = "fork() failed";
        out_p.close_all();
        err_p.close_all();
        return r;
    }

    if (pid == 0) {
        ::dup2(out_p.write_fd, STDOUT_FILENO);
        ::dup2(err_p.write_fd, STDERR_FILENO);
        out_p.close_all();
        err_p.close_all();

        std::vector<char*> argv;
        argv.reserve(su_args.size() + 1);
        for (const auto& a : su_args) {
            argv.push_back(const_cast<char*>(a.c_str()));
        }
        argv.push_back(nullptr);

        ::execvp(argv[0], argv.data());
        std::perror("execvp");
        ::_exit(127);
    }

    out_p.close_write();
    err_p.close_write();

    std::string out_data = read_all(out_p.read_fd);
    std::string err_data = read_all(err_p.read_fd);
    out_p.close_all();
    err_p.close_all();

    int status = 0;
    ::waitpid(pid, &status, 0);

    ExecResult r;
    r.stdout_data = std::move(out_data);
    r.stderr_data = std::move(err_data);
    if (WIFEXITED(status)) {
        r.exit_code = WEXITSTATUS(status);
    } else if (WIFSIGNALED(status)) {
        r.exit_code = 128 + WTERMSIG(status);
    } else {
        r.exit_code = -1;
    }
    r.ok = (r.exit_code == 0);
    return r;
}

} // namespace

ExecResult RootBridge::exec_root(const std::string& cmd) {
    ExecResult r = run_with_su({"su", "-c", cmd});
    if (r.ok) return r;

    ExecResult r2 = run_with_su({"su", "-W", "-c", cmd});
    if (r2.ok) return r2;

    return r;
}

bool RootBridge::probe_root() {
    ExecResult r = exec_root("id");
    if (!r.ok) return false;
    return r.stdout_data.find("uid=0") != std::string::npos;
}

} // namespace amr
