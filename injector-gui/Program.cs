using System;
using System.Windows;

namespace Receipt
{
    static class Program
    {
        [STAThread]
        static void Main(string[] args)
        {
            // 沙盒自动化自检模式：Receipt.exe --selftest
            // 自检逻辑已迁回 C++（ReceiptCore.dll 的 CoreSelfTest）。
            if (args.Length > 0 && args[0] == "--selftest")
            {
                var r = ReceiptCore.SelfTest();
                Console.WriteLine(r.Message);
                Environment.Exit(r.Ok ? 0 : 1);
            }

            var app = new Application();
            app.Run(new MainWindow());
        }
    }
}
