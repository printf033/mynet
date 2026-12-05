#pragma once

/**
 * @file agentSafety.hpp
 * @brief 工作区路径沙箱、Shell 命令规范前缀分类、风险评估、敏感环境变量清洗与可取消子进程执行。
 *
 * 综合 Codewhale execpolicy/command_safety.rs 与 termagent safety.rs 设计。
 */

#include "agentTypes.hpp"

#include <algorithm>
#include <array>
#include <cctype>
#include <cerrno>
#include <chrono>
#include <csignal>
#include <cstring>
#include <expected>
#include <fcntl.h>
#include <filesystem>
#include <poll.h>
#include <stop_token>
#include <string>
#include <string_view>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include <utility>
#include <vector>

extern char **environ;

namespace mynet::agent::safety
{

    namespace fs = std::filesystem;

    /**
     * @brief 将用户路径约束到工作区根目录内，阻断 `..` 词法逃逸与符号链接逃逸
     */
    [[nodiscard]] inline std::expected<fs::path, std::string> resolveInRoot(const std::string &root,
                                                                            std::string_view userPath)
    {
        std::error_code ec;
        fs::path rootAbs = fs::absolute(root, ec);
        if (ec)
        {
            return std::unexpected("cannot resolve workspace root");
        }
        rootAbs = rootAbs.lexically_normal();

        fs::path p;
        if (userPath.empty())
        {
            p = rootAbs;
        }
        else
        {
            if (userPath.find('\0') != std::string_view::npos)
            {
                return std::unexpected("invalid path");
            }
            fs::path u(userPath);
            if (u.is_absolute())
            {
                const fs::path inside = u.lexically_relative(rootAbs);
                const bool outside = inside.empty() || *inside.begin() == "..";
                p = outside ? (rootAbs / u.relative_path()) : u;
            }
            else
            {
                p = rootAbs / u;
            }
        }
        p = p.lexically_normal();

        const fs::path rel = p.lexically_relative(rootAbs);
        for (auto it = rel.begin(); it != rel.end(); ++it)
        {
            if (*it == "..")
            {
                return std::unexpected("path escapes workspace");
            }
            if (*it != ".")
            {
                break;
            }
        }

        // symlink 逃逸防护
        fs::path existing = p;
        fs::path suffix;
        while (!existing.empty())
        {
            std::error_code ecExists;
            if (fs::exists(existing, ecExists) && !ecExists)
            {
                break;
            }
            const fs::path name = existing.filename();
            if (name.empty())
            {
                break;
            }
            suffix = suffix.empty() ? name : (name / suffix);
            existing = existing.parent_path();
        }

        std::error_code ecCanon;
        fs::path real = existing;
        if (fs::path canon = fs::canonical(existing, ecCanon); !ecCanon)
        {
            real = canon;
        }
        real = suffix.empty() ? real.lexically_normal() : (real / suffix).lexically_normal();

        std::error_code ecRoot;
        fs::path rootCanon = rootAbs;
        if (fs::path rc = fs::canonical(rootAbs, ecRoot); !ecRoot)
        {
            rootCanon = rc;
        }
        const fs::path realRel = real.lexically_relative(rootCanon);
        for (auto it = realRel.begin(); it != realRel.end(); ++it)
        {
            if (*it == "..")
            {
                return std::unexpected("path escapes workspace (symlink)");
            }
        }
        return real;
    }

    // ---- Shell 词法切分与规范命令前缀分类（Codewhale command_safety.rs） ----

    [[nodiscard]] inline std::vector<std::string> tokenizeShellWords(std::string_view cmd)
    {
        std::vector<std::string> tokens;
        std::string cur;
        bool inSingle = false;
        bool inDouble = false;
        bool escaped = false;

        auto flush = [&]()
        {
            if (!cur.empty())
            {
                tokens.push_back(std::move(cur));
                cur.clear();
            }
        };

        for (size_t i = 0; i < cmd.size(); ++i)
        {
            const char c = cmd[i];
            if (escaped)
            {
                cur.push_back(c);
                escaped = false;
                continue;
            }
            if (c == '\\' && !inSingle)
            {
                escaped = true;
                continue;
            }
            if (c == '\'' && !inDouble)
            {
                inSingle = !inSingle;
                continue;
            }
            if (c == '"' && !inSingle)
            {
                inDouble = !inDouble;
                continue;
            }
            if (!inSingle && !inDouble)
            {
                if (std::isspace(static_cast<unsigned char>(c)))
                {
                    flush();
                    continue;
                }
                if (c == ';' || c == '&' || c == '|' || c == '(' || c == ')' || c == '`')
                {
                    flush();
                    tokens.emplace_back(1, c);
                    continue;
                }
            }
            cur.push_back(c);
        }
        flush();
        return tokens;
    }

    [[nodiscard]] inline std::string toLowerAscii(std::string_view s)
    {
        std::string out(s);
        for (char &c : out)
        {
            c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        }
        return out;
    }

    /**
     * @brief 提取首段命令的规范动作前缀（忽略 -s / --flag 参数，如 `git status -s` -> `git status`）
     */
    [[nodiscard]] inline std::string canonicalCommandPrefix(std::string_view cmd)
    {
        static constexpr std::pair<std::string_view, uint8_t> kArity[] = {
            {"git status", 2},   {"git diff", 2},    {"git log", 2},      {"git show", 2},
            {"git branch", 2},   {"git checkout", 2},{"git switch", 2},   {"git add", 2},
            {"git commit", 2},   {"git push", 2},    {"git pull", 2},     {"git reset", 2},
            {"git clean", 2},    {"git worktree", 2},{"cargo test", 2},   {"cargo build", 2},
            {"cargo check", 2},  {"cargo run", 2},   {"cmake --build", 2},{"npm run", 3},
            {"npm test", 2},     {"pnpm run", 3},    {"docker compose", 3},{"kubectl get", 3},
            {"kubectl delete", 3},{"python", 2},     {"python3", 2},
        };

        auto tokens = tokenizeShellWords(cmd);
        std::vector<std::string> posWords;
        for (const auto &t : tokens)
        {
            if (t == ";" || t == "&" || t == "|" || t == "(" || t == ")")
            {
                break;
            }
            if (t.starts_with('-'))
            {
                continue;
            }
            std::string word = t;
            const size_t slash = word.rfind('/');
            if (posWords.empty() && slash != std::string::npos)
            {
                word = word.substr(slash + 1);
            }
            posWords.push_back(toLowerAscii(word));
            if (posWords.size() >= 3)
            {
                break;
            }
        }
        if (posWords.empty())
        {
            return {};
        }
        if (posWords.size() >= 2)
        {
            const std::string two = posWords[0] + " " + posWords[1];
            for (const auto &[prefix, arity] : kArity)
            {
                if (two == prefix)
                {
                    if (arity >= 3 && posWords.size() >= 3)
                    {
                        return two + " " + posWords[2];
                    }
                    return two;
                }
            }
        }
        return posWords[0];
    }

    [[nodiscard]] inline bool isPrivilegeEscalation(std::string_view cmd)
    {
        static constexpr std::array<std::string_view, 5> kPrivBins = {"sudo", "su", "doas", "pkexec", "run0"};
        const auto tokens = tokenizeShellWords(cmd);
        for (const auto &tok : tokens)
        {
            const size_t slash = tok.rfind('/');
            const std::string_view bin = (slash == std::string::npos) ? std::string_view(tok)
                                                                      : std::string_view(tok).substr(slash + 1);
            for (const auto priv : kPrivBins)
            {
                if (bin == priv)
                {
                    return true;
                }
            }
        }
        return false;
    }

    [[nodiscard]] inline bool commandIsHighRisk(std::string_view cmd)
    {
        const std::string lower = toLowerAscii(cmd);
        static constexpr std::array<std::string_view, 16> kHighPatterns = {
            "rm -rf /",     "rm -fr /",      "mkfs",           "dd if=",
            "dd of=/dev",   ":(){",          "chmod -r 777 /", "chown -r",
            "shutdown",     "reboot",        "poweroff",       "halt",
            "> /dev/sd",    "> /dev/nvme",   "git push --force","git reset --hard",
        };
        for (const auto pat : kHighPatterns)
        {
            if (lower.find(pat) != std::string::npos)
            {
                return true;
            }
        }
        for (const std::string_view netTool : {"curl", "wget"})
        {
            const size_t at = lower.find(netTool);
            if (at != std::string::npos &&
                (lower.find("| sh", at) != std::string::npos || lower.find("| bash", at) != std::string::npos))
            {
                return true;
            }
        }
        return false;
    }

    [[nodiscard]] inline bool commandIsReadOnly(std::string_view cmd)
    {
        if (cmd.find('>') != std::string_view::npos || cmd.find("&&") != std::string_view::npos ||
            cmd.find(';') != std::string_view::npos || cmd.find('`') != std::string_view::npos ||
            cmd.find("$(") != std::string_view::npos)
        {
            return false;
        }
        const std::string prefix = canonicalCommandPrefix(cmd);
        static constexpr std::array<std::string_view, 13> kReadOnlyPrefixes = {
            "ls",      "cat",       "head",      "tail",       "pwd",    "echo",
            "which",   "wc",        "git status","git diff",   "git log","git show",
            "git branch",
        };
        for (const auto ro : kReadOnlyPrefixes)
        {
            if (prefix == ro)
            {
                return true;
            }
        }
        return false;
    }

    [[nodiscard]] inline bool isSensitiveEnvName(std::string_view key) noexcept
    {
        const std::string upper = [&]()
        {
            std::string u(key);
            for (char &c : u)
            {
                c = static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
            }
            return u;
        }();
        return upper.ends_with("_API_KEY") || upper.ends_with("_TOKEN") ||
               upper.find("SECRET") != std::string::npos || upper.find("PASSWORD") != std::string::npos ||
               upper.starts_with("OPENAI_") || upper.starts_with("AWS_") ||
               upper.starts_with("AZURE_") || upper.starts_with("GOOGLE_APPLICATION") ||
               upper == "SSH_AUTH_SOCK";
    }

    /**
     * @brief 构造清洗掉敏感凭据的子进程环境变量列表（对齐 termagent scrub_env）
     */
    [[nodiscard]] inline std::vector<std::string> buildScrubbedEnv()
    {
        std::vector<std::string> env;
        if (::environ == nullptr)
        {
            return env;
        }
        for (char **p = ::environ; *p != nullptr; ++p)
        {
            std::string_view entry(*p);
            const size_t eq = entry.find('=');
            if (eq == std::string_view::npos)
            {
                continue;
            }
            if (!isSensitiveEnvName(entry.substr(0, eq)))
            {
                env.emplace_back(entry);
            }
        }
        return env;
    }

    /**
     * @brief 使用清洗后的环境变量在独立进程组内执行 Shell 命令，支持超时与 std::stop_token 取消
     */
    [[nodiscard]] inline std::expected<std::string, std::string>
    runShellCommand(std::string_view command, std::string_view cwd, int timeoutMs = 30000,
                    size_t maxOutputBytes = 60 * 1024, std::stop_token stopToken = {})
    {
        if (command.empty())
        {
            return std::unexpected("missing `command`");
        }
        if (stopToken.stop_requested())
        {
            return std::unexpected("cancelled before execution");
        }

        int pipeFds[2]{-1, -1};
        if (::pipe2(pipeFds, O_CLOEXEC) != 0)
        {
            return std::unexpected("cannot create pipe for shell command");
        }

        const std::string cmdStr(command);
        const std::string cwdStr(cwd);
        const std::vector<std::string> envStrings = buildScrubbedEnv();
        std::vector<char *> envp;
        envp.reserve(envStrings.size() + 1);
        for (const auto &s : envStrings)
        {
            envp.push_back(const_cast<char *>(s.c_str()));
        }
        envp.push_back(nullptr);

        const char *argv[] = {"/bin/sh", "-c", cmdStr.c_str(), nullptr};

        const pid_t pid = ::fork();
        if (pid < 0)
        {
            ::close(pipeFds[0]);
            ::close(pipeFds[1]);
            return std::unexpected("cannot fork shell process");
        }
        if (pid == 0)
        {
            // 子进程仅调用 async-signal-safe 系统调用
            ::setpgid(0, 0);
            ::dup2(pipeFds[1], STDOUT_FILENO);
            ::dup2(pipeFds[1], STDERR_FILENO);
            ::close(pipeFds[0]);
            ::close(pipeFds[1]);
            if (!cwdStr.empty())
            {
                (void)::chdir(cwdStr.c_str());
            }
            ::execve("/bin/sh", const_cast<char *const *>(argv), envp.data());
            ::_exit(127);
        }

        ::close(pipeFds[1]);
        const int flags = ::fcntl(pipeFds[0], F_GETFL, 0);
        if (flags >= 0)
        {
            (void)::fcntl(pipeFds[0], F_SETFL, flags | O_NONBLOCK);
        }

        std::string output;
        char buf[4096];
        const auto start = std::chrono::steady_clock::now();
        bool timedOut = false;
        bool cancelled = false;
        bool eof = false;

        while (!eof)
        {
            if (stopToken.stop_requested())
            {
                cancelled = true;
                ::kill(-pid, SIGKILL);
                ::kill(pid, SIGKILL);
                break;
            }
            if (timeoutMs > 0)
            {
                const auto elapsedMs = std::chrono::duration_cast<std::chrono::milliseconds>(
                                           std::chrono::steady_clock::now() - start)
                                           .count();
                if (elapsedMs >= timeoutMs)
                {
                    timedOut = true;
                    ::kill(-pid, SIGKILL);
                    ::kill(pid, SIGKILL);
                    break;
                }
            }

            struct pollfd pfd{};
            pfd.fd = pipeFds[0];
            pfd.events = POLLIN;
            const int pr = ::poll(&pfd, 1, 50);
            if (pr < 0)
            {
                if (errno == EINTR)
                {
                    continue;
                }
                break;
            }
            if (pr > 0)
            {
                for (;;)
                {
                    const ssize_t n = ::read(pipeFds[0], buf, sizeof(buf));
                    if (n > 0)
                    {
                        if (output.size() < maxOutputBytes)
                        {
                            const size_t take = std::min(static_cast<size_t>(n), maxOutputBytes - output.size());
                            output.append(buf, take);
                        }
                    }
                    else if (n == 0)
                    {
                        eof = true;
                        break;
                    }
                    else
                    {
                        if (errno == EINTR)
                            continue;
                        if (errno == EAGAIN || errno == EWOULDBLOCK)
                            break;
                        eof = true;
                        break;
                    }
                }
            }
        }
        ::close(pipeFds[0]);

        int status = 0;
        while (::waitpid(pid, &status, 0) < 0 && errno == EINTR)
        {
        }

        if (cancelled)
        {
            return std::unexpected("command cancelled");
        }
        if (timedOut)
        {
            output += "\n[timed out after " + std::to_string(timeoutMs) + " ms]";
            return std::unexpected(output);
        }
        if (WIFEXITED(status))
        {
            const int code = WEXITSTATUS(status);
            if (code != 0)
            {
                output += "\n[exit code: " + std::to_string(code) + "]";
            }
        }
        else if (WIFSIGNALED(status))
        {
            output += "\n[killed by signal " + std::to_string(WTERMSIG(status)) + "]";
        }
        return output;
    }

} // namespace mynet::agent::safety
