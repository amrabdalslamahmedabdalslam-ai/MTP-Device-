#pragma once

#include <string>

namespace amr {

struct ExecResult {
    int exit_code = -1;
    std::string stdout_data;
    std::string stderr_data;
    bool ok = false;
};

class RootBridge {
public:
    // Executes command via `su -c "<cmd>"`.
    // Falls back to `su -W -c "<cmd>"` on first failure (BakaSU-specific).
    ExecResult exec_root(const std::string& cmd);

    // Returns true if root is available (probes via `id` and checks uid=0).
    bool probe_root();
};

} // namespace amr
