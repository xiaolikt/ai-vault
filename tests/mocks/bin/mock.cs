// Cross-platform test doubles for the CLIs the extension starts.
//
// On POSIX tests/mocks/bin/{bw,ente,zenity,wl-copy,wl-paste} are shell scripts.
// Windows cannot start those directly, so helpers.mjs compiles this file with
// the .NET Framework C# compiler and copies it under each program's name.
// The behaviour mirrors the shell scripts beside it; keep the two in sync.
using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;

internal static class Mock
{
    private static readonly UTF8Encoding Utf8 = new UTF8Encoding(false);

    private static string Env(string name, string fallback)
    {
        return Environment.GetEnvironmentVariable(name) ?? fallback;
    }

    private static string Dir(string name, string fallback)
    {
        string dir = Env(name, fallback);
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void Out(string text)
    {
        Console.Out.Write(text);
    }

    private static void Err(string text)
    {
        Console.Error.Write(text);
    }

    private static void Append(string file, string text)
    {
        // Several mock CLIs can run at once (the overlapping-call tests). The
        // shell scripts append atomically enough; File.AppendAllText on Windows
        // does not share the file with a second writer, so retry a busy open.
        for (int attempt = 0; attempt < 50; attempt++)
        {
            try
            {
                using (var stream = new FileStream(file, FileMode.Append, FileAccess.Write, FileShare.ReadWrite))
                using (var writer = new StreamWriter(stream, Utf8))
                    writer.Write(text);
                return;
            }
            catch (IOException)
            {
                Thread.Sleep(20);
            }
        }
    }

    private static string[] Lines(string file)
    {
        return File.Exists(file) ? File.ReadAllLines(file, Utf8) : new string[0];
    }

    private static bool Has(string file)
    {
        return File.Exists(file);
    }

    // Items the bw mock created or edited, one per line of bw-items.tsv:
    //   <id><TAB><base64 of the item as bw would hand it back>
    private static string StoreGet(string dir, string id)
    {
        string file = Path.Combine(dir, "bw-items.tsv");
        if (!Has(file)) return null;
        foreach (string line in Lines(file))
        {
            int tab = line.IndexOf('\t');
            if (tab > 0 && line.Substring(0, tab) == id)
                return Encoding.UTF8.GetString(Convert.FromBase64String(line.Substring(tab + 1)));
        }
        return null;
    }

    private static void StorePut(string dir, string id, string b64, bool whole)
    {
        string body = Encoding.UTF8.GetString(Convert.FromBase64String(b64));
        string item = body;
        if (!whole)
        {
            if (body.StartsWith("{", StringComparison.Ordinal)) body = body.Substring(1);
            item = "{\"object\":\"item\",\"id\":\"" + id + "\",\"folderId\":null,\"favorite\":false," + body;
        }
        string file = Path.Combine(dir, "bw-items.tsv");
        List<string> kept = new List<string>();
        if (Has(file)) foreach (string line in Lines(file)) if (!line.StartsWith(id + "\t", StringComparison.Ordinal)) kept.Add(line);
        kept.Add(id + "\t" + Convert.ToBase64String(Encoding.UTF8.GetBytes(item)));
        File.WriteAllLines(file, kept.ToArray(), Utf8);
    }

    private static string TakeFirst(string file)
    {
        if (!Has(file)) return "";
        string[] lines = Lines(file);
        string first = lines.Length == 0 ? "" : lines[0];
        if (lines.Length > 1)
        {
            string[] rest = new string[lines.Length - 1];
            Array.Copy(lines, 1, rest, 0, rest.Length);
            File.WriteAllLines(file, rest, Utf8);
        }
        else File.Delete(file);
        return first;
    }

    private static int Bw(string[] args)
    {
        string dir = Dir("OMP_VAULT_BW_MOCK_DIR", Path.Combine(Path.GetTempPath(), "bw-mock-state"));
        if (args.Length > 0 && args[0] == "--version")
        {
            Out("mock-1.0.0\n");
            return 0;
        }
        Append(Path.Combine(dir, "bw.log"), string.Join(" ", args) + "\n");
        string locked = Path.Combine(dir, "locked");
        if (Has(locked)) File.Delete(locked);
        string command = string.Join(" ", args);
        if (command == "status --nointeraction")
        {
            if (Env("OMP_VAULT_BW_MOCK_UNAUTH", "0") == "1")
                Out("{\"serverUrl\":null,\"lastSync\":null,\"status\":\"unauthenticated\"}\n");
            else if (Env("BW_SESSION", "") == "GOOD_SESSION")
                Out("{\"serverUrl\":\"https://vault.example.com\",\"status\":\"unlocked\",\"userEmail\":\"t@example.com\"}\n");
            else
                Out("{\"serverUrl\":\"https://vault.example.com\",\"status\":\"locked\",\"userEmail\":\"t@example.com\"}\n");
            return 0;
        }
        if (command == "unlock --passwordenv BW_MASTER_PASSWORD --raw")
        {
            string countFile = Path.Combine(dir, "unlocks");
            int count = 0;
            if (Has(countFile)) int.TryParse(File.ReadAllText(countFile).Trim(), out count);
            File.WriteAllText(countFile, (count + 1).ToString(), Utf8);
            if (Env("BW_MASTER_PASSWORD", "") == "testmaster")
            {
                File.WriteAllText(Path.Combine(dir, "session"), "");
                Out("GOOD_SESSION\n");
                return 0;
            }
            Err("wrong pw\n");
            return 1;
        }
        if (command == "sync --nointeraction") return 0;
        if (args.Length >= 3 && args[0] == "get" && args[1] == "item")
        {
            string deleted = Path.Combine(dir, "bw-deleted");
            if (Has(deleted) && Array.IndexOf(Lines(deleted), args[2]) >= 0) { Err("Not found.\n"); return 1; }
        }
        if (command == "list items --nointeraction")
        {
            string fixture = Path.Combine(dir, "list.json");
            if (Has(fixture)) { Out(File.ReadAllText(fixture)); return 0; }
            var items = new Dictionary<string, string>();
            items["aaaa1111-1111-4111-8111-111111111111"] = "{\"id\":\"aaaa1111-1111-4111-8111-111111111111\",\"name\":\"TestService\",\"login\":{\"username\":\"alice\",\"password\":\"supersecret-value-123\",\"totp\":null,\"uris\":[{\"uri\":\"https://test.example.com\"}]},\"notes\":\"note-secret-abc\",\"fields\":[{\"name\":\"API_KEY\",\"value\":\"hf_sk-abc987xyz456\",\"type\":1}]}";
            items["bbbb2222-2222-4222-8222-222222222222"] = "{\"id\":\"bbbb2222-2222-4222-8222-222222222222\",\"name\":\"OtherService\",\"login\":{\"username\":\"bob\",\"password\":\"other-pw-999\",\"uris\":[]},\"fields\":[]}";
            items["cccc3333-3333-4333-8333-333333333333"] = "{\"id\":\"cccc3333-3333-4333-8333-333333333333\",\"type\":3,\"name\":\"CorpCard\",\"card\":{\"cardholderName\":\"Li Jun\",\"brand\":\"Visa\",\"number\":\"4111111111111111\",\"expMonth\":\"12\",\"expYear\":\"2029\",\"code\":\"123\"}}";
            items["dddd4444-4444-4444-8444-444444444444"] = "{\"id\":\"dddd4444-4444-4444-8444-444444444444\",\"type\":2,\"name\":\"WifiNote\",\"secureNote\":{},\"notes\":\"guest network: hunter2\"}";
            string store = Path.Combine(dir, "bw-items.tsv");
            if (Has(store)) foreach (string line in Lines(store))
            {
                int tab = line.IndexOf('\t');
                if (tab > 0) items[line.Substring(0, tab)] = Encoding.UTF8.GetString(Convert.FromBase64String(line.Substring(tab + 1)));
            }
            string gone = Path.Combine(dir, "bw-deleted");
            if (Has(gone)) foreach (string id in Lines(gone)) items.Remove(id);
            Out("[" + string.Join(",", items.Values) + "]\n");
            return 0;
        }
        if (command.StartsWith("delete item ", StringComparison.Ordinal))
        {
            Append(Path.Combine(dir, "bw-deleted"), args[2] + "\n");
            return 0;
        }
        if (command == "get item aaaa1111-1111-4111-8111-111111111111 --nointeraction")
        {
            Out("{\"id\":\"aaaa1111-1111-4111-8111-111111111111\",\"name\":\"TestService\",\"login\":{\"username\":\"alice\",\"password\":\"supersecret-value-123\",\"uris\":[]},\"fields\":[{\"name\":\"API_KEY\",\"value\":\"hf_sk-abc987xyz456\",\"type\":1}]}\n");
            return 0;
        }
        if (command == "get item bbbb2222-2222-4222-8222-222222222222 --nointeraction")
        {
            Out("{\"id\":\"bbbb2222-2222-4222-8222-222222222222\",\"name\":\"OtherService\",\"login\":{\"username\":\"bob\",\"password\":\"other-pw-999\",\"uris\":[]},\"fields\":[]}\n");
            return 0;
        }
        if (command == "get item cccc3333-3333-4333-8333-333333333333 --nointeraction")
        {
            Out("{\"id\":\"cccc3333-3333-4333-8333-333333333333\",\"type\":3,\"name\":\"CorpCard\",\"card\":{\"cardholderName\":\"Li Jun\",\"brand\":\"Visa\",\"number\":\"4111111111111111\",\"expMonth\":\"12\",\"expYear\":\"2029\",\"code\":\"123\"}}\n");
            return 0;
        }
        if (command == "get item dddd4444-4444-4444-8444-444444444444 --nointeraction")
        {
            Out("{\"id\":\"dddd4444-4444-4444-8444-444444444444\",\"type\":2,\"name\":\"WifiNote\",\"secureNote\":{},\"notes\":\"guest network: hunter2\"}\n");
            return 0;
        }
        if (command == "create item --nointeraction" ||
            (command.StartsWith("edit item ", StringComparison.Ordinal) && command.EndsWith(" --nointeraction", StringComparison.Ordinal)))
        {
            string b64 = Console.In.ReadToEnd().Trim();
            // One line per write (bw-created.jsonl): the command, and the base64
            // item JSON it was given on stdin. What is written is kept, so a
            // later get or edit item sees it.
            Append(Path.Combine(dir, "bw-created.jsonl"), "{\"args\":\"" + command + "\",\"b64\":\"" + b64 + "\"}\n");
            string id;
            if (command.StartsWith("edit item ", StringComparison.Ordinal)) id = args[2];
            else
            {
                string countFile = Path.Combine(dir, "bw-creates");
                int n = 0;
                if (Has(countFile)) int.TryParse(File.ReadAllText(countFile, Utf8).Trim(), out n);
                File.WriteAllText(countFile, (n + 1).ToString(), Utf8);
                id = "saved-item-" + (n + 1).ToString();
            }
            // An edit is given the whole item as bw handed it back; a create, the bare request.
            StorePut(dir, id, b64, command.StartsWith("edit item ", StringComparison.Ordinal));
            Out("{\"id\":\"" + id + "\"}\n");
            return 0;
        }
        if (command == "list folders --nointeraction")
        {
            Out("[{\"object\":\"folder\",\"id\":\"folder-1\",\"name\":\"Clients\"},{\"object\":\"folder\",\"id\":\"folder-2\",\"name\":\"Personal\"}]\n");
            return 0;
        }
        if (command == "get item eeee5555-5555-4555-8555-555555555555 --nointeraction")
        {
            Out("{\"object\":\"item\",\"id\":\"eeee5555-5555-4555-8555-555555555555\",\"organizationId\":null,\"folderId\":\"folder-1\",\"type\":1,\"name\":\"LinkedLogin\",\"notes\":null,\"favorite\":true,\"reprompt\":0,\"fields\":[{\"name\":\"API_KEY\",\"value\":\"hf_sk-abc987xyz456\",\"type\":1,\"linkedId\":null}],\"login\":{\"username\":\"alice\",\"password\":\"changed-in-bitwarden\",\"passwordRevisionDate\":\"2026-01-01T00:00:00Z\",\"totp\":null,\"uris\":[{\"uri\":\"https://test.example.com\",\"match\":1}]}}\n");
            return 0;
        }
        if (command == "lock --nointeraction")
        {
            if (Has(Path.Combine(dir, "fail-lock"))) return 1;
            File.WriteAllText(locked, "");
            return 0;
        }
        if (command.StartsWith("get item ", StringComparison.Ordinal) && command.EndsWith(" --nointeraction", StringComparison.Ordinal))
        {
            string kept = StoreGet(dir, args[2]);
            if (kept != null)
            {
                Out(kept + "\n");
                return 0;
            }
            Err("Not found.\n");
            return 1;
        }
        Err("mock bw: unhandled: " + command + "\n");
        return 1;
    }

    private static int Ente(string[] args)
    {
        string dir = Dir("ENTE_MOCK_DIR", Path.Combine(Path.GetTempPath(), "ente-mock"));
        Append(Path.Combine(dir, "ente.log"), string.Join(" ", args) + "\n");
        string key = Env("ENTE_CLI_VAULT_KEY", "");
        Append(Path.Combine(dir, "ente.env"), "key=" + key + "\n");
        if (Has(Path.Combine(dir, "unauthenticated")))
        {
            Err("no account logged in; run ente account login --app auth\n");
            return 3;
        }
        if (Has(Path.Combine(dir, "no-cache")))
        {
            Err("nothing has been synced yet\n");
            return 4;
        }
        List<string> kept = new List<string>();
        foreach (string arg in args)
            if (arg != "--json" && arg != "--no-input" && arg != "--offline") kept.Add(arg);
        string command = string.Join(" ", kept.ToArray());
        if (command == "auth code list")
        {
            string once = Path.Combine(dir, "list-fails-once");
            if (Has(once))
            {
                File.Delete(once);
                Err("sync needed\n");
                return 1;
            }
            Out("[{\"id\":\"c1\",\"name\":\"GitHub\",\"issuer\":\"github.com\",\"accountName\":\"octo@example.com\",\"type\":\"totp\"},\n {\"id\":\"c2\",\"name\":\"Cloudflare\",\"issuer\":\"Cloudflare\",\"accountName\":\"ops@example.com\",\"type\":\"totp\"},\n {\"id\":\"c3\",\"name\":\"Steam\",\"issuer\":\"Steam\",\"accountName\":\"gamer\",\"type\":\"steam\"}]\n");
            return 0;
        }
        if (command == "auth code view GitHub")
        {
            Out("{\"id\":\"c1\",\"name\":\"GitHub\",\"issuer\":\"github.com\",\"accountName\":\"octo@example.com\",\"type\":\"totp\",\"otp\":\"00420731\",\"validUntil\":\"2030-01-01T00:00:30Z\"}\n");
            return 0;
        }
        if (command.StartsWith("auth code view ", StringComparison.Ordinal))
        {
            Err("no saved code matches that entry\n");
            return 1;
        }
        if (command == "account list")
        {
            Out("[{\"name\":\"default\",\"email\":\"t@example.com\",\"apps\":[\"auth\"]}]\n");
            return 0;
        }
        Err("mock ente: unhandled: " + command + "\n");
        return 2;
    }

    private static int Zenity(string[] args)
    {
        string dir = Dir("OMP_VAULT_MOCK", Path.Combine(Path.GetTempPath(), "omp-vault-mock"));
        string trace = string.Join(" ", args).Replace("\n", "⏎");
        Append(Env("ZENITY_LOG", Path.Combine(dir, "zenity.log")), trace + "\n");

        // prompt.test.mjs drives a smaller direct-answer interface.
        if (Env("ZENITY_STDERR", "") != "") Err(Env("ZENITY_STDERR", "") + "\n");
        if (Env("ZENITY_CODE", "") != "") return int.Parse(Env("ZENITY_CODE", "0"));
        if (Environment.GetEnvironmentVariable("ZENITY_VALUE") != null)
        {
            Out(Env("ZENITY_VALUE", "") + "\n");
            return 0;
        }

        foreach (string arg in args)
        {
            if (arg == "--password")
            {
                bool master = false;
                foreach (string other in args)
                {
                    if (!other.StartsWith("--title=", StringComparison.Ordinal)) continue;
                    string title = other.Substring("--title=".Length);
                    if (title.Contains("主密码") || title.Contains("解锁") || title.Contains("创建") ||
                        title.Contains("master password") || title.Contains("unlock")) master = true;
                }
                if (master)
                {
                    if (Has(Path.Combine(dir, "master-no-ui")))
                    {
                        Err("cannot open display\n");
                        return 1;
                    }
                    if (Has(Path.Combine(dir, "hold-master")))
                    {
                        File.WriteAllText(Path.Combine(dir, "master-open"), "");
                        for (int i = 0; i < 500; i++)
                        {
                            if (Has(Path.Combine(dir, "master-release"))) break;
                            Thread.Sleep(20);
                        }
                        if (!Has(Path.Combine(dir, "master-release"))) return 5;
                    }
                    string passwords = Path.Combine(dir, "passwords");
                    Out((Has(passwords) && new FileInfo(passwords).Length > 0 ? TakeFirst(passwords) : "testmaster") + "\n");
                }
                else
                {
                    string entry = Path.Combine(dir, "entry-passwords");
                    Out((Has(entry) ? TakeFirst(entry) : "") + "\n");
                }
                return 0;
            }
            if (arg == "--entry")
            {
                string entries = Path.Combine(dir, "entries");
                Out((Has(entries) ? TakeFirst(entries) : "") + "\n");
                return 0;
            }
            if (arg == "--question")
            {
                string questions = Path.Combine(dir, "questions");
                if (Has(questions))
                {
                    string answer = TakeFirst(questions);
                    return answer == "n" || answer == "no" ? 1 : 0;
                }
                return Has(Path.Combine(dir, "deny")) ? 1 : 0;
            }
        }
        return 0;
    }

    private static int WlCopy(string[] args)
    {
        string dir = Dir("OMP_VAULT_BW_MOCK_DIR", Path.Combine(Path.GetTempPath(), "bw-mock-state"));
        string clipboard = Path.Combine(dir, "clipboard");
        if (args.Length > 0 && args[0] == "-c")
        {
            File.WriteAllText(clipboard, "");
            return 0;
        }
        string hold = Path.Combine(dir, "clipboard-hold");
        if (Has(hold))
        {
            File.WriteAllText(Path.Combine(dir, "clipboard-started"), "");
            while (Has(hold)) Thread.Sleep(20);
        }
        using (var stdin = Console.OpenStandardInput())
        using (var file = File.Create(clipboard))
            stdin.CopyTo(file);
        Append(Path.Combine(dir, "clipboard.copies"), File.ReadAllText(clipboard, Utf8) + "\n");
        return 0;
    }

    private static int WlPaste(string[] args)
    {
        string dir = Dir("OMP_VAULT_BW_MOCK_DIR", Path.Combine(Path.GetTempPath(), "bw-mock-state"));
        string clipboard = Path.Combine(dir, "clipboard");
        string value = Has(clipboard) ? File.ReadAllText(clipboard, Utf8) : "";
        if (args.Length == 0 || args[0] != "--no-newline") value += "\n";
        Out(value);
        return 0;
    }

    // The ad-hoc CLI of one test, chosen with AV_FAKE_CLI. Each mirrors the
    // `#!/bin/sh` program that test writes on POSIX; keep the two in sync.
    private static int TestCli(string[] args)
    {
        if (Env("AV_FAKE_CLI", "") == "garbled")
        {
            Out("not json\n");
            return 0;
        }
        // "a tokenless legacy status is re-probed with --requester": refused
        // once, as an old binary would, then answered; a marker beside the
        // program tells the two apart, as it does in the shell program.
        string marker = Path.Combine(Path.GetDirectoryName(Path.GetFullPath(Environment.GetCommandLineArgs()[0])), "probed");
        if (args.Length > 1 && args[0] == "status" && args[1] == "--requester")
        {
            if (!Has(marker))
            {
                File.WriteAllText(marker, "");
                Err("error: unexpected argument '--requester' found\n");
                return 2;
            }
            Out("{\"mode\":\"time\",\"requester\":\"" + (args.Length > 2 ? args[2] : "") + "\",\"token\":\"t-new\"}\n");
            return 0;
        }
        if (args.Length > 0 && args[0] == "status")
        {
            Out("{\"mode\":\"time\",\"requester\":\"legacy\",\"token\":null}\n");
            return 0;
        }
        return 1;
    }

    private static int FakeCli(string[] args)
    {
        if (Env("AV_FAKE_CLI", "") != "") return TestCli(args);
        bool next = Env("AV_CLI_VERSION", "legacy") == "next";
        string command = string.Join(" ", args);
        if (args.Length > 1 && args[0] == "status" && args[1] == "--requester")
        {
            if (!next)
            {
                Err("error: unexpected argument '--requester' found\n");
                return 2;
            }
            Out("{\"requester\":\"" + (args.Length > 2 ? args[2] : "") + "\"}\n");
            return 0;
        }
        if (args.Length > 0 && args[0] == "prompt-lock")
        {
            if (!next)
            {
                Err("error: unrecognized subcommand 'prompt-lock'\n");
                return 2;
            }
            Out("ready\n");
            Console.In.ReadToEnd();
            return 0;
        }
        if (args.Length > 0 && args[0] == "status")
        {
            Out("{\"requester\":\"legacy\"}\n");
            return 0;
        }
        return 1;
    }

    private static int Main(string[] args)
    {
        string name = Path.GetFileNameWithoutExtension(Environment.GetCommandLineArgs()[0]).ToLowerInvariant();
        if (name == "ai-vault") return FakeCli(args);
        if (name == "bw") return Bw(args);
        if (name == "ente") return Ente(args);
        if (name == "zenity") return Zenity(args);
        if (name == "wl-copy") return WlCopy(args);
        if (name == "wl-paste") return WlPaste(args);
        if (name == "xdpyinfo") return Env("XDPYINFO_FAIL", "") == "" ? 0 : 1;
        Err("mock: unknown program name " + name + "\n");
        return 2;
    }
}
