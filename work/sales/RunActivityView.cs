using System;
using System.Drawing;
using System.Windows.Forms;

internal sealed class RunActivityView : Panel
{
    private readonly ListView events = new ListView
    {
        Name = "activity-events", View = View.Details, FullRowSelect = true, MultiSelect = false,
        HideSelection = false, HeaderStyle = ColumnHeaderStyle.Nonclickable, Dock = DockStyle.Fill,
        AccessibleName = "运行记录"
    };
    private readonly Label detail = new Label
    {
        Name = "activity-detail", Dock = DockStyle.Bottom, Height = 76, Padding = new Padding(12, 8, 12, 8),
        BackColor = Color.White, ForeColor = DesktopTheme.Ink, Text = "选择一条记录查看详情。"
    };
    private readonly Label empty = new Label
    {
        Dock = DockStyle.Fill, TextAlign = ContentAlignment.MiddleCenter, ForeColor = DesktopTheme.Muted,
        Text = "运行代理检测或启动 Claude Code 后，记录会显示在这里。"
    };

    internal RunActivityView()
    {
        Name = "run-activity";
        events.ForeColor = DesktopTheme.Ink;
        events.Columns.Add("时间", 75);
        events.Columns.Add("步骤", 106);
        events.Columns.Add("结果", 140);
        events.SelectedIndexChanged += (sender, args) =>
        {
            detail.Text = events.SelectedItems.Count == 0 ? "选择一条记录查看详情。" :
                (string)events.SelectedItems[0].Tag;
        };
        Controls.Add(events);
        Controls.Add(detail);
        Controls.Add(empty);
        empty.BringToFront();
        detail.Visible = false;
    }

    internal void Record(string step, string result, string description)
    {
        var entry = new ListViewItem(new[] { DateTime.Now.ToString("HH:mm:ss"), step, result }) { Tag = description };
        events.Items.Insert(0, entry);
        if (events.Items.Count > 100) events.Items.RemoveAt(100);
        empty.Visible = false;
        detail.Visible = true;
        if (events.SelectedItems.Count == 0) entry.Selected = true;
    }
}
