using System;
using System.IO;
using Receipt;

class Program
{
    static void Main(string[] args)
    {
        if (args.Length < 2)
        {
            PrintUsage();
            return;
        }

        string target = args[0];   // 进程名 或 PID
        string dll = args[1];      // DLL 完整路径

        InjectMethod method = InjectMethod.LoadLibrary;
        bool randomize = false, unlink = false, erase = false;

        for (int i = 2; i < args.Length; i++)
        {
            switch (args[i].ToLower())
            {
                case "--method":
                    if (i + 1 < args.Length && int.TryParse(args[++i], out int m)) method = (InjectMethod)m;
                    break;
                case "--randomize": randomize = true; break;
                case "--unlink": unlink = true; break;
                case "--erase": erase = true; break;
            }
        }

        if (!File.Exists(dll))
        {
            Console.WriteLine($"[失败] DLL 不存在：{dll}");
            return;
        }

        // 解析目标进程
        int pid;
        if (int.TryParse(target, out pid))
        {
            // 直接 PID
        }
        else
        {
            pid = FindProcessByName(target);
            if (pid == 0)
            {
                Console.WriteLine($"[失败] 未找到进程：{target}");
                return;
            }
        }

        Console.WriteLine($"[注入] 目标 PID={pid}，方法={method}，DLL={dll}");
        if (randomize) Console.WriteLine("      选项：载荷随机化");
        if (unlink) Console.WriteLine("      选项：PEB 摘链");
        if (erase) Console.WriteLine("      选项：PE 头抹除");

        var r = Injector.Inject(pid, dll, method, randomize, unlink, erase);
        Console.WriteLine($"{(r.Ok ? "[成功]" : "[失败]")} {r.Message}");
    }

    static int FindProcessByName(string name)
    {
        foreach (var p in System.Diagnostics.Process.GetProcesses())
        {
            if (p.ProcessName.Equals(name, StringComparison.OrdinalIgnoreCase))
                return p.Id;
        }
        return 0;
    }

    static void PrintUsage()
    {
        Console.WriteLine("Receipt 注入器（命令行版）");
        Console.WriteLine("用法：ReceiptCLI <进程名或PID> <DLL路径> [选项]");
        Console.WriteLine();
        Console.WriteLine("选项：");
        Console.WriteLine("  --method 0~4    注入方式（0=LoadLibrary 1=线程劫持 2=NtCreateThreadEx 3=手动映射 4=APC）");
        Console.WriteLine("  --randomize     载荷随机化");
        Console.WriteLine("  --unlink        PEB 摘链");
        Console.WriteLine("  --erase         PE 头抹除");
        Console.WriteLine();
        Console.WriteLine("示例：");
        Console.WriteLine("  ReceiptCLI notepad C:\\test.dll");
        Console.WriteLine("  ReceiptCLI 1234 C:\\test.dll --method 3 --unlink --erase");
    }
}
