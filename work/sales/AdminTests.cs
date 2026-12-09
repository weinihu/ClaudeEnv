using System;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Windows.Forms;

internal static class AdminTests
{
    [STAThread]
    private static void Main(string[] args)
    {
        try
        {
            Environment.SetEnvironmentVariable("CLAUDEENV_ADMIN_DIAGNOSTICS", "1");
            TestWorkerErrorDiagnostics(args[0]);
            TestWorkerAcceptsUtf8Bom(args[0]);
            Run(args[0]);
            Console.WriteLine("Admin EXE UI, bundled runtime, and database persistence verified.");
        }
        catch (Exception error)
        {
            Console.Error.WriteLine(error.GetType().FullName);
            Console.Error.WriteLine(error.Message);
            Console.Error.WriteLine(error.StackTrace);
            Environment.ExitCode = 1;
        }
    }

    private static void TestWorkerErrorDiagnostics(string folder)
    {
        using (var runtime = new AdminRuntime(Path.Combine(folder, "diagnostics.sqlite"),
            Path.Combine(folder, "runtime-v1.4")))
        {
            IOException failure = null;
            try { runtime.Send(new { action = "unknown-test-operation" }).GetAwaiter().GetResult(); }
            catch (IOException error) { failure = error; }
            Check(failure != null && failure.Message.Contains("Unknown operation"),
                "test mode preserves the worker error detail for diagnosis. Actual: " +
                (failure == null ? "no IOException" : failure.Message));
        }
    }

    private static void TestWorkerAcceptsUtf8Bom(string folder)
    {
        var runtimeFolder = Path.Combine(folder, "runtime-v1.4");
        var database = Path.Combine(folder, "bom-test.sqlite");
        var start = new ProcessStartInfo(Path.Combine(runtimeFolder, "node.exe"))
        {
            Arguments = "\"admin-worker.mjs\" \"" + database + "\"",
            WorkingDirectory = runtimeFolder,
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        using (var worker = Process.Start(start))
        {
            var request = Encoding.UTF8.GetBytes("\uFEFF\uFEFF{\"action\":\"list\"}\n");
            worker.StandardInput.BaseStream.Write(request, 0, request.Length);
            worker.StandardInput.BaseStream.Flush();
            var response = worker.StandardOutput.ReadLine();
            worker.StandardInput.Close();
            Check(worker.WaitForExit(5000), "worker shuts down after the BOM compatibility request");
            Check(response != null && response.Contains("\"ok\":true"),
                "admin worker accepts a UTF-8 BOM before its first JSON command. Actual: " + response);
        }
    }

    private static void Run(string folder)
    {
        Application.EnableVisualStyles();
        Application.SetCompatibleTextRenderingDefault(false);
        Directory.CreateDirectory(folder);
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var available = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        using (var form = new AdminWindow(folder))
        {
            form.Show();
            var issue = Button(form, "issue-card");
            Application.DoEvents();
            Wait(() => issue.Enabled);
            Check(File.Exists(Path.Combine(folder, "runtime-v1.4", "node.exe")),
                "bundled runtime extracted. Status: " + Field<Label>(form, "feedback").Text);
            var original = new string('A', 16);
            var replacement = new string('B', 16);
            SubmitCard(form, issue, original);
            var copy = Button(form, "copy-card");
            Wait(() => copy.Enabled);
            var cards = Field<ListView>(form, "cards");
            Check(cards.Columns.Count == 6 && cards.Columns[0].Text == "卡密" && cards.Items.Count == 1 &&
                cards.Items[0].Text == original, "list shows the full card as the primary value");
            Check(form.Controls.Find("reset-card", true).Length == 0, "old card cannot be unbound for activation elsewhere");
            var edit = Button(form, "edit-card");
            Wait(() => copy.Enabled && edit.Enabled, 5000);
            SubmitCard(form, edit, replacement);
            Wait(() => copy.Enabled);
            Check(cards.Items.Count == 1 && cards.Items[0].Text == replacement, "changed card is visible");
            var search = Field<TextBox>(form, "search");
            search.Text = "aAaAa";
            Check(cards.Items.Count == 0, "old card is absent from search");
            search.Text = "bBbBb";
            Check(cards.Items.Count == 1 && cards.Items[0].Text == replacement, "partial search is case insensitive");
            search.Clear();
            Field<NumericUpDown>(form, "port").Value = available;
            var start = Button(form, "start-server");
            start.PerformClick();
            Wait(() => start.Enabled && start.Text == "停止服务");
            var request = WebRequest.Create("http://127.0.0.1:" + available + "/admin");
            request.Proxy = null;
            request.Timeout = 3000;
            try { using (request.GetResponse()) throw new InvalidOperationException("Unexpected admin route"); }
            catch (WebException error)
            {
                using (var response = (HttpWebResponse)error.Response)
                    Check(response != null && response.StatusCode == HttpStatusCode.NotFound, "public admin endpoint unavailable");
            }
            form.Size = form.MinimumSize;
            Application.DoEvents();
            using (var image = new Bitmap(form.Width, form.Height))
            {
                form.DrawToBitmap(image, new Rectangle(Point.Empty, form.Size));
                image.Save(Path.Combine(folder, "admin.png"));
            }
            start.PerformClick();
            Wait(() => start.Enabled && start.Text == "启动服务");
            form.Close();
        }
        using (var form = new AdminWindow(folder))
        {
            form.Show();
            Application.DoEvents();
            Wait(() => Button(form, "issue-card").Enabled);
            var cards = Field<ListView>(form, "cards");
            Check(cards.Items.Count == 1 && cards.Items[0].Text == new string('B', 16),
                "the full replacement card persists across restart");
            Check(Field<NumericUpDown>(form, "port").Value == available, "port persisted across restart");
            cards.Items[0].Selected = true;
            ConfirmDeletion(form);
            Wait(() => cards.Items.Count == 0 && Button(form, "issue-card").Enabled);
            form.Close();
        }
        using (var form = new AdminWindow(folder))
        {
            form.Show();
            Application.DoEvents();
            Wait(() => Button(form, "issue-card").Enabled);
            Check(Field<ListView>(form, "cards").Items.Count == 0, "deleted card stays removed after restart");
            form.Close();
        }
        TestLegacyRows(folder);
        TestSupportLookup();
    }

    private static void TestSupportLookup()
    {
        var record = new AdminRuntime.Card
        {
            id = "fixture", Value = "3FJ8H7MXK4NZQ2DV", clientId = "74A771AE67898F73497B4E2D88748927",
            activated = 1760000000, created = 1759900000, bound = 1,
            proxies = new[]
            {
                new AdminRuntime.ProxyRecord { endpoint = "http://203.0.113.18:8080", seen = 1760000200 },
                new AdminRuntime.ProxyRecord { endpoint = "socks5://203.0.113.17:1080", seen = 1760000100 }
            }
        };
        var search = typeof(AdminWindow).GetMethod("MatchesSearch", BindingFlags.NonPublic | BindingFlags.Static);
        foreach (var query in new[] { "3FJ8H7", record.clientId.ToLowerInvariant(), "203.0.113.17", "203.0.113.18:8080",
            "socks5://example:private@203.0.113.17:1080" })
            Check((bool)search.Invoke(null, new object[] { record, query, null }), "support record matches " + query.Split('@').Last());
        Check(!(bool)search.Invoke(null, new object[] { record, "203.0.113.19", null }), "unrelated proxies do not match");
    }

    private static void TestLegacyRows(string folder)
    {
        var path = Path.Combine(folder, "licenses.sqlite");
        AdminRuntime.Reply first, second;
        using (var runtime = new AdminRuntime(path, Path.Combine(folder, "runtime-v1.4")))
        {
            first = runtime.Send(new { action = "issue" }).GetAwaiter().GetResult();
            second = runtime.Send(new { action = "issue" }).GetAwaiter().GetResult();
        }
        using (var form = new AdminWindow(folder))
        {
            form.Show();
            Application.DoEvents();
            Wait(() => Button(form, "issue-card").Enabled);
            var cards = Field<ListView>(form, "cards");
            var search = Field<TextBox>(form, "search");
            Check(cards.Items.Count == 2 && cards.Items[0].Text != cards.Items[1].Text &&
                cards.Items.Cast<ListViewItem>().All(row => row.Text.Contains("校验尾码")), "legacy entries are distinguishable");
            search.Text = first.card;
            Check(cards.Items.Count == 1, "pasting a full card finds its legacy entry");
            Application.DoEvents();
            Check(Button(form, "recover-card").Enabled, "legacy row is selected for recovery");
            SubmitCard(form, Button(form, "recover-card"), first.card, false, second.card);
            Wait(() => Button(form, "issue-card").Enabled);
            Check(cards.Items.Count == 2 && cards.Items.Cast<ListViewItem>().Any(row => row.Text == first.card),
                "recovered original appears in full. " + Field<Label>(form, "feedback").Text);
            Application.DoEvents();
            var recovered = cards.Items.Cast<ListViewItem>().Single(row => row.Text == first.card);
            foreach (var row in cards.SelectedItems.Cast<ListViewItem>().ToArray()) row.Selected = false;
            recovered.Selected = true;
            Application.DoEvents();
            Check(Button(form, "copy-card").Enabled, "the recovered card can be selected and copied");
            search.Text = second.card;
            Check(cards.Items.Count == 1, "second legacy card can be found after recovering the first");
            Application.DoEvents();
            var edit = Button(form, "edit-card");
            Check(edit.Enabled && edit.Text == "换发卡密", "legacy card has a reissue action. Enabled: " +
                edit.Enabled + ", text: " + edit.Text + ", selected: " + cards.SelectedItems.Count +
                ", row type: " + (cards.Items[0].Text.Contains("校验尾码") ? "legacy" : "full"));
            var replacement = "NS-" + new string('C', 48);
            SubmitCard(form, edit, replacement);
            Wait(() => Button(form, "issue-card").Enabled);
            Check(cards.Items.Count == 2 && cards.Items.Cast<ListViewItem>().Any(row => row.Text == replacement),
                "selected hash-only record is replaced with a complete card. " + Field<Label>(form, "feedback").Text);
            form.Close();
        }
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern IntPtr FindWindow(string className, string title);
    [DllImport("user32.dll")]
    private static extern uint GetWindowThreadProcessId(IntPtr window, out uint process);
    [DllImport("user32.dll")]
    private static extern bool PostMessage(IntPtr window, uint message, IntPtr wParam, IntPtr lParam);

    private static void ConfirmDeletion(AdminWindow form)
    {
        using (var timer = new System.Windows.Forms.Timer { Interval = 30 })
        {
            timer.Tick += (sender, args) =>
            {
                var dialog = FindWindow("#32770", "删除卡密");
                uint owner;
                if (dialog == IntPtr.Zero || GetWindowThreadProcessId(dialog, out owner) == 0 ||
                    owner != Process.GetCurrentProcess().Id) return;
                timer.Stop();
                PostMessage(dialog, 0x0111, new IntPtr(1), IntPtr.Zero);
            };
            timer.Start();
            Button(form, "delete-card").PerformClick();
        }
    }

    private static void SubmitCard(AdminWindow parent, Button button, string value, bool generated = true, string wrongCard = null)
    {
        var submitted = false;
        using (var timer = new System.Windows.Forms.Timer { Interval = 30 })
        {
            timer.Tick += (sender, args) =>
            {
                var dialog = Application.OpenForms.Cast<Form>().FirstOrDefault(form => form != parent && form.Modal);
                if (dialog == null) return;
                timer.Stop();
                var field = dialog.Controls.Find("card-value", true).OfType<TextBox>().Single();
                Check(generated ? Regex.IsMatch(field.Text, @"\A[2-9A-HJ-NP-Z]{16}\z") : field.Text.Length == 0,
                    "card editor opens with the expected default");
                if (wrongCard != null)
                {
                    field.Text = wrongCard;
                    dialog.AcceptButton.PerformClick();
                    var error = (Label)dialog.Controls.Find("card-error", true).Single();
                    Check(dialog.DialogResult == DialogResult.None && error.Text.Contains("不匹配"),
                        "the original selection is retained while a wrong card is corrected");
                }
                field.Text = value;
                submitted = true;
                dialog.AcceptButton.PerformClick();
            };
            timer.Start();
            button.PerformClick();
            var cards = Field<ListView>(parent, "cards");
            var selected = cards.SelectedItems.Count == 0 ? null : (AdminRuntime.Card)cards.SelectedItems[0].Tag;
            var busy = (bool)typeof(AdminWindow).GetField("busy", BindingFlags.Instance | BindingFlags.NonPublic).GetValue(parent);
            var forms = String.Join(", ", Application.OpenForms.Cast<Form>()
                .Select(form => form.Text + " [visible=" + form.Visible + ", modal=" + form.Modal + "]"));
            Check(submitted, "card editor accepted input for " + button.Name + ". Enabled=" + button.Enabled +
                ", selected=" + cards.SelectedItems.Count + ", rows=" + cards.Items.Count + ", feedback=" +
                Field<Label>(parent, "feedback").Text + ", copy=" + Button(parent, "copy-card").Enabled +
                ", busy=" + busy + ", selected-revoked=" + (selected == null ? "none" :
                    selected.revoked.HasValue ? selected.revoked.Value.ToString() : "null") + ", forms=" + forms);
        }
    }

    private static Button Button(Control form, string name) { return (Button)form.Controls.Find(name, true)[0]; }
    private static T Field<T>(AdminWindow form, string name)
    {
        return (T)typeof(AdminWindow).GetField(name, BindingFlags.Instance | BindingFlags.NonPublic).GetValue(form);
    }
    private static void Wait(Func<bool> ready, int timeoutMilliseconds = 60000)
    {
        var clock = Stopwatch.StartNew();
        while (!ready() && clock.ElapsedMilliseconds < timeoutMilliseconds) { Application.DoEvents(); Thread.Sleep(20); }
        if (ready()) return;
        var form = Application.OpenForms.Cast<Form>().OfType<AdminWindow>().FirstOrDefault();
        var feedback = form == null ? "no admin window" : Field<Label>(form, "feedback").Text;
        var actions = form == null ? "" : ", issue=" + Button(form, "issue-card").Enabled +
            ", copy=" + Button(form, "copy-card").Enabled + ", edit=" + Button(form, "edit-card").Enabled +
            ", busy=" + typeof(AdminWindow).GetField("busy", BindingFlags.Instance | BindingFlags.NonPublic).GetValue(form) +
            ", selected=" + Field<ListView>(form, "cards").SelectedItems.Count;
        throw new InvalidOperationException("UI operation timed out after " + clock.ElapsedMilliseconds +
            " ms. Feedback: " + feedback + actions);
    }
    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
