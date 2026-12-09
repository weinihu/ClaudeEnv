using System.Drawing;
using System.Drawing.Drawing2D;
using System.Windows.Forms;

internal static class DesktopTheme
{
    internal static readonly Color Canvas = Color.FromArgb(243, 247, 249);
    internal static readonly Color Ink = Color.FromArgb(24, 41, 50);
    internal static readonly Color Muted = Color.FromArgb(70, 89, 103);
    internal static readonly Color Accent = Color.FromArgb(13, 100, 86);
    internal static readonly Color Header = Color.FromArgb(19, 52, 55);
    internal static readonly Color Border = Color.FromArgb(201, 215, 220);

    internal static void Style(Button button, bool primary)
    {
        button.FlatStyle = FlatStyle.Flat;
        button.UseVisualStyleBackColor = false;
        button.BackColor = primary ? Accent : Color.White;
        button.ForeColor = primary ? Color.White : Ink;
        button.FlatAppearance.BorderColor = primary ? Accent : Border;
        button.FlatAppearance.MouseOverBackColor = primary ? Color.FromArgb(14, 82, 74) : Color.FromArgb(227, 239, 240);
    }

    internal sealed class Surface : Panel
    {
        internal Surface()
        {
            DoubleBuffered = true;
            BackColor = Color.White;
            ResizeRedraw = true;
        }

        protected override void OnPaintBackground(PaintEventArgs args)
        {
            var graphics = args.Graphics;
            graphics.Clear(Parent == null ? Canvas : Parent.BackColor);
            graphics.SmoothingMode = SmoothingMode.AntiAlias;
            if (Width < 64 || Height < 48) return;
            for (var spread = 8; spread >= 1; spread--)
            {
                using (var shadow = new SolidBrush(Color.FromArgb(4, 82, 113, 136)))
                using (var edge = Round(new Rectangle(9 - spread, 7 - spread / 2, Width - 18 + spread * 2,
                    Height - 14 + spread), 12 + spread))
                    graphics.FillPath(shadow, edge);
            }
            using (var fill = new SolidBrush(BackColor))
            using (var edge = Round(new Rectangle(9, 3, Width - 18, Height - 14), 12))
                graphics.FillPath(fill, edge);
        }

        private static GraphicsPath Round(Rectangle bounds, int radius)
        {
            var path = new GraphicsPath();
            var size = radius * 2;
            path.AddArc(bounds.Left, bounds.Top, size, size, 180, 90);
            path.AddArc(bounds.Right - size, bounds.Top, size, size, 270, 90);
            path.AddArc(bounds.Right - size, bounds.Bottom - size, size, size, 0, 90);
            path.AddArc(bounds.Left, bounds.Bottom - size, size, size, 90, 90);
            path.CloseFigure();
            return path;
        }
    }
}
