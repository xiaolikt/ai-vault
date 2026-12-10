// ai-vault — the Windows dialogs: one password, one line of text, or a yes/no.
//
// A small WinForms program, built by csc during `cargo build` and shipped
// beside ai-vault.exe. It started life as PowerShell scripts, which cost about
// two seconds a window: loading the assemblies and compiling the DPI helper.
// Here the DPI helper is native, the palette is read from the settings Windows
// already keeps, and a window opens in about 150 ms.
//
// Protocol, on the stdin/stdout the host gave us (never a console of its own):
//
//   request    one JSON object, UTF-8: {"kind":"password"|"text"|"confirm",
//              "title":…, "label":…, "mask":bool, "ok":…, "cancel":…,
//              "show":…, "allow":…, "deny":…}
//   response   one JSON object: {"ok":bool,"value":"…","cancelled":bool,
//              "on":"a screen"|""}
//
// Exit codes are the CLI's contract, not this program's business: it answers in
// JSON and lets ai-vault decide.

using System;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Windows.Forms;
using Microsoft.Win32;

namespace AiVault
{
    internal static class Native
    {
        [DllImport("user32.dll")] internal static extern bool SetProcessDPIAware();
        [DllImport("dwmapi.dll")] internal static extern int DwmSetWindowAttribute(IntPtr hwnd, int attribute, ref int value, int size);
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] internal static extern IntPtr OpenInputDesktop(int flags, bool inherit, uint access);
        [DllImport("user32.dll")] internal static extern bool CloseDesktop(IntPtr desktop);
        [DllImport("user32.dll")] internal static extern IntPtr GetProcessWindowStation();
        [DllImport("user32.dll", CharSet = CharSet.Unicode)] internal static extern bool GetUserObjectInformationW(IntPtr obj, int index, out UserObjectFlags info, int length, out int needed);

        internal const int DESKTOP_READOBJECTS = 0x0001;
        internal const int UOI_FLAGS = 1;
        internal const uint WSF_VISIBLE = 0x0001;

        [StructLayout(LayoutKind.Sequential)]
        internal struct UserObjectFlags
        {
            internal int Inherit;
            internal int Reserved;
            internal uint Flags;
        }

        [DllImport("user32.dll")] internal static extern IntPtr GetForegroundWindow();
        [DllImport("user32.dll")] internal static extern bool IsWindow(IntPtr hwnd);
        [DllImport("user32.dll")] internal static extern bool SetForegroundWindow(IntPtr hwnd);
        [DllImport("user32.dll")] internal static extern uint GetWindowThreadProcessId(IntPtr hwnd, IntPtr process);
        [DllImport("kernel32.dll")] internal static extern uint GetCurrentThreadId();
        [DllImport("user32.dll")] internal static extern bool AttachThreadInput(uint thread, uint other, bool attach);
        [DllImport("user32.dll")] internal static extern void keybd_event(byte key, byte scan, uint flags, UIntPtr extra);
        [StructLayout(LayoutKind.Sequential)]
        internal struct Flash
        {
            internal uint Size;
            internal IntPtr Window;
            internal uint Flags;
            internal uint Count;
            internal uint Timeout;
        }
        [DllImport("user32.dll")] internal static extern bool FlashWindowEx(ref Flash flash);

        internal static bool InFront(IntPtr window)
        {
            return GetForegroundWindow() == window;
        }

        /// Give a window that has just opened the foreground, and with it the
        /// keyboard: a password window that nobody can type into until it is
        /// clicked is not a prompt. Windows hands the foreground only to the
        /// process already in front, to one that process started, or to the one
        /// the last keystroke went to, and a dialog started by an agent's CLI
        /// under a terminal host (herdr, VS Code, a shell behind a service) is
        /// none of these, several processes away from whatever the user is
        /// looking at. Left alone, such a window opens on top and inactive, and
        /// its taskbar button blinks. So the plain call first, then the two ways
        /// round the rule that still work; once more a moment later if a menu
        /// closing or a window opening elsewhere refused them; and in the end the
        /// button flashes until the user comes. What is typed elsewhere goes to
        /// this window from the moment it opens: that is what it is for, and the
        /// confirm window answers Deny to a stray Enter.
        internal static void ToFront(IntPtr window)
        {
            TryFront(window, 0);
        }

        /// How long to wait before trying again, each time.
        private static readonly int[] Again = { 150, 450 };

        private static void TryFront(IntPtr window, int attempt)
        {
            if (!IsWindow(window)) return; // closed meanwhile
            if (TakeFront(window)) return;
            if (attempt < Again.Length)
            {
                var later = new Timer { Interval = Again[attempt] };
                later.Tick += delegate { later.Stop(); later.Dispose(); TryFront(window, attempt + 1); };
                later.Start();
                return;
            }
            // Nothing took: the window in front runs elevated, or the desktop is
            // not taking changes. Ask for attention without seizing it: the
            // caption and the taskbar button flash until the window is in front.
            var flash = new Flash();
            flash.Size = (uint)Marshal.SizeOf(typeof(Flash));
            flash.Window = window;
            flash.Flags = 0xF; // FLASHW_ALL | FLASHW_TIMERNOFG
            FlashWindowEx(ref flash);
        }

        /// One round: the plain call, then the two ways round the rule.
        private static bool TakeFront(IntPtr window)
        {
            if (SetForegroundWindow(window) && InFront(window)) return true;

            // Sharing the foreground thread's input for an instant: attached to
            // the thread in front, this one may hand the foreground to its own
            // window. Detached again whatever happens, or the two threads would
            // keep typing as one.
            uint me = GetCurrentThreadId();
            uint front = GetWindowThreadProcessId(GetForegroundWindow(), IntPtr.Zero);
            if (front != 0 && AttachThreadInput(me, front, true))
            {
                try { SetForegroundWindow(window); }
                finally { AttachThreadInput(me, front, false); }
                if (InFront(window)) return true;
            }

            // A tap on Alt: the system takes it as the user turning to the
            // keyboard, and the next call goes through. A menu that was open in
            // front closes with it, which is what refused the calls above.
            keybd_event(0x12, 0, 0, UIntPtr.Zero); // VK_MENU down
            SetForegroundWindow(window);
            keybd_event(0x12, 0, 2, UIntPtr.Zero); // KEYEVENTF_KEYUP
            return InFront(window);
        }
    }

    internal sealed class Theme
    {
        internal float Scale = 1f;
        internal bool Dark;
        internal Color Accent = Color.FromArgb(0, 120, 212);
        internal Color AccentHover;
        internal Color OnAccent = Color.White;
        internal Color Paper, Card, Hover, Line, Ink, Muted;
        internal string Ui = "Segoe UI";

        internal static Theme Read()
        {
            var t = new Theme();
            try
            {
                int dpi = ReadInt(@"Control Panel\Desktop\WindowMetrics", "AppliedDPI", 96);
                if (dpi > 96 && Native.SetProcessDPIAware()) t.Scale = dpi / 96f;
            }
            catch { }
            try { t.Dark = ReadInt(@"Software\Microsoft\Windows\CurrentVersion\Themes\Personalize", "AppsUseLightTheme", 1) == 0; }
            catch { }
            try
            {
                using (var key = Registry.CurrentUser.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\Explorer\Accent"))
                {
                    var palette = key == null ? null : key.GetValue("AccentPalette") as byte[];
                    if (palette != null && palette.Length >= 4) t.Accent = Color.FromArgb(palette[2], palette[1], palette[0]);
                }
            }
            catch { }
            t.AccentHover = Color.FromArgb(Math.Min(255, t.Accent.R + 24), Math.Min(255, t.Accent.G + 24), Math.Min(255, t.Accent.B + 24));
            t.OnAccent = (0.299 * t.Accent.R + 0.587 * t.Accent.G + 0.114 * t.Accent.B) > 150 ? Color.Black : Color.White;
            if (t.Dark)
            {
                t.Paper = Color.FromArgb(32, 32, 32); t.Card = Color.FromArgb(43, 43, 43); t.Hover = Color.FromArgb(54, 54, 54);
                t.Line = Color.FromArgb(66, 66, 66); t.Ink = Color.White; t.Muted = Color.FromArgb(170, 170, 170);
            }
            else
            {
                t.Paper = Color.FromArgb(243, 243, 243); t.Card = Color.White; t.Hover = Color.FromArgb(234, 234, 234);
                t.Line = Color.FromArgb(173, 173, 173); t.Ink = Color.FromArgb(26, 26, 26); t.Muted = Color.FromArgb(96, 96, 96);
            }
            try
            {
                foreach (var family in new System.Drawing.Text.InstalledFontCollection().Families)
                {
                    if (family.Name == "Microsoft YaHei UI") { t.Ui = family.Name; break; }
                }
            }
            catch { }
            return t;
        }

        private static int ReadInt(string path, string name, int fallback)
        {
            using (var key = Registry.CurrentUser.OpenSubKey(path))
            {
                var value = key == null ? null : key.GetValue(name);
                return value == null ? fallback : Convert.ToInt32(value);
            }
        }

        internal int Px(double value) { return (int)Math.Round(value * Scale); }

        internal Font Font(double size) { return new Font(Ui, (float)size, FontStyle.Regular, GraphicsUnit.Point); }

        internal Font Font(double size, FontStyle style) { return new Font(Ui, (float)size, style, GraphicsUnit.Point); }

        /// Whether the desktop this thread runs on is the one the user sees.
        /// USEROBJECTFLAGS on the window station is not enough: a background
        /// ss session has a visible station and no screen, and a locked screen
        /// still takes a window (it is simply not shown).
        internal static bool OnScreen()
        {
            try
            {
                Native.UserObjectFlags flags;
                int needed;
                if (!Native.GetUserObjectInformationW(Native.GetProcessWindowStation(), Native.UOI_FLAGS, out flags, Marshal.SizeOf(typeof(Native.UserObjectFlags)), out needed))
                    return false;
                if ((flags.Flags & Native.WSF_VISIBLE) == 0) return false;
                var desktop = Native.OpenInputDesktop(0, false, Native.DESKTOP_READOBJECTS);
                if (desktop == IntPtr.Zero) return false;
                Native.CloseDesktop(desktop);
                return true;
            }
            catch { return false; }
        }

        internal static void Round(Control control, int radius)
        {
            int w = control.Width, h = control.Height, d = Math.Min(radius * 2, Math.Min(w, h));
            if (d < 2) return;
            var path = new GraphicsPath();
            path.AddArc(0, 0, d, d, 180, 90); path.AddArc(w - d, 0, d, d, 270, 90);
            path.AddArc(w - d, h - d, d, d, 0, 90); path.AddArc(0, h - d, d, d, 90, 90);
            path.CloseFigure();
            control.Region = new Region(path);
        }
    }

    internal sealed class Request
    {
        internal string Kind = "password";
        internal string Title = "ai-vault";
        internal string Label = "";
        internal bool Mask;
        internal bool Reveal;
        /// The process that asked. The window closes when it is gone: nobody is
        /// left to receive the answer.
        internal int Parent;
        internal string Ok = "OK", Cancel = "Cancel", Show = "Show", Allow = "Allow", Deny = "Deny";

        internal static Request Parse(string json)
        {
            var r = new Request();
            var values = Json.Objects(json);
            r.Kind = Json.Str(values, "kind", r.Kind);
            r.Title = Json.Str(values, "title", r.Title);
            r.Label = Json.Str(values, "label", r.Label);
            r.Mask = Json.Bool(values, "mask", r.Mask);
            r.Reveal = Json.Bool(values, "reveal", r.Mask);
            r.Parent = (int)Json.Num(values, "parent", 0);
            r.Ok = Json.Str(values, "ok", r.Ok);
            r.Cancel = Json.Str(values, "cancel", r.Cancel);
            r.Show = Json.Str(values, "show", r.Show);
            r.Allow = Json.Str(values, "allow", r.Allow);
            r.Deny = Json.Str(values, "deny", r.Deny);
            return r;
        }
    }

    /// Just enough JSON for one flat object of strings and booleans.
    internal static class Json
    {
        internal static Dictionary<string, object> Objects(string text)
        {
            var result = new Dictionary<string, object>(StringComparer.Ordinal);
            int i = 0;
            SkipSpace(text, ref i);
            if (i >= text.Length || text[i] != '{') return result;
            i++;
            while (i < text.Length)
            {
                SkipSpace(text, ref i);
                if (i < text.Length && text[i] == '}') break;
                if (i >= text.Length || text[i] != '"') break;
                string key = String(text, ref i);
                SkipSpace(text, ref i);
                if (i >= text.Length || text[i] != ':') break;
                i++;
                SkipSpace(text, ref i);
                if (i < text.Length && text[i] == '"') result[key] = String(text, ref i);
                else if (string.CompareOrdinal(text, i, "true", 0, 4) == 0) { result[key] = true; i += 4; }
                else if (string.CompareOrdinal(text, i, "false", 0, 5) == 0) { result[key] = false; i += 5; }
                else { int start = i; while (i < text.Length && text[i] != ',' && text[i] != '}') i++; result[key] = text.Substring(start, i - start).Trim(); }
                SkipSpace(text, ref i);
                if (i < text.Length && text[i] == ',') i++;
            }
            return result;
        }

        private static void SkipSpace(string text, ref int i)
        {
            while (i < text.Length && char.IsWhiteSpace(text[i])) i++;
        }

        private static string String(string text, ref int i)
        {
            var sb = new StringBuilder();
            i++; // opening quote
            while (i < text.Length)
            {
                char c = text[i++];
                if (c == '"') break;
                if (c != '\\') { sb.Append(c); continue; }
                if (i >= text.Length) break;
                char e = text[i++];
                switch (e)
                {
                    case 'n': sb.Append('\n'); break;
                    case 'r': sb.Append('\r'); break;
                    case 't': sb.Append('\t'); break;
                    case 'b': sb.Append('\b'); break;
                    case 'f': sb.Append('\f'); break;
                    case 'u':
                        if (i + 4 <= text.Length) { sb.Append((char)Convert.ToInt32(text.Substring(i, 4), 16)); i += 4; }
                        break;
                    default: sb.Append(e); break;
                }
            }
            return sb.ToString();
        }

        internal static string Str(Dictionary<string, object> values, string key, string fallback)
        {
            object value;
            return values.TryGetValue(key, out value) && value is string ? (string)value : fallback;
        }

        internal static double Num(Dictionary<string, object> values, string key, double fallback)
        {
            object value;
            double parsed;
            return values.TryGetValue(key, out value) && value is string && double.TryParse((string)value, out parsed) ? parsed : fallback;
        }

        internal static bool Bool(Dictionary<string, object> values, string key, bool fallback)
        {
            object value;
            return values.TryGetValue(key, out value) && value is bool ? (bool)value : fallback;
        }

        internal static string Quote(string text)
        {
            var sb = new StringBuilder("\"");
            foreach (char c in text ?? "")
            {
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20) sb.Append("\\u").Append(((int)c).ToString("x4"));
                        else sb.Append(c);
                        break;
                }
            }
            return sb.Append('"').ToString();
        }
    }

    internal sealed class Dialog : Form
    {
        private readonly Theme theme;
        private readonly Request request;
        private TextBox box;
        private Label mask;
        private Label caret;
        private Panel field;
        private Panel inner;
        private LinkLabel show;
        private Timer blink;
        private bool revealed;
        internal string Value = "";
        internal bool Accepted;
        /// The answer the window produced, whatever path led there: a click, a
        internal bool Cancelled;

        internal Dialog(Theme theme, Request request)
        {
            this.theme = theme;
            this.request = request;
            SuspendLayout();
            Text = request.Title;
            FormBorderStyle = FormBorderStyle.FixedDialog;
            MaximizeBox = false; MinimizeBox = false;
            AutoScaleMode = AutoScaleMode.None;
            StartPosition = FormStartPosition.CenterScreen;
            TopMost = true;
            BackColor = theme.Paper;
            Font = theme.Font(10);
            Icon = new Icon(SystemIcons.Shield, theme.Px(16), theme.Px(16));
            ClientSize = new Size(theme.Px(460), theme.Px(200));
            if (theme.Dark)
            {
                try { int on = 1; Native.DwmSetWindowAttribute(Handle, 20, ref on, sizeof(int)); }
                catch { }
            }
            Build();
            ResumeLayout();
            // The window belongs to the process that asked. If that process is
            // killed while the window is up, nobody is left to receive the
            // answer: close it rather than leave it on the desktop.
            if (request.Parent > 0)
            {
                var watchdog = new Timer { Interval = 1500 };
                watchdog.Tick += delegate
                {
                    try { System.Diagnostics.Process.GetProcessById(request.Parent); }
                    catch (ArgumentException) { watchdog.Stop(); Close(); }
                };
                watchdog.Start();
            }
        }

        private Label AddText()
        {
            var lbl = new Label();
            lbl.Text = request.Label;
            lbl.Font = theme.Font(10.5);
            lbl.ForeColor = theme.Ink;
            lbl.Left = theme.Px(24); lbl.Top = theme.Px(22); lbl.Width = theme.Px(412);
            using (var g = lbl.CreateGraphics())
                lbl.Height = (int)g.MeasureString(lbl.Text, lbl.Font, lbl.Width).Height + theme.Px(2);
            Controls.Add(lbl);
            return lbl;
        }

        private Button NewButton(string text, DialogResult result, string kind)
        {
            var b = new Button();
            b.Text = text; b.DialogResult = result; b.FlatStyle = FlatStyle.Flat; b.Tag = kind;
            b.Size = new Size(theme.Px(96), theme.Px(34));
            b.Font = theme.Font(10, kind == "quiet" ? FontStyle.Regular : FontStyle.Bold);
            if (kind == "accent")
            {
                b.FlatAppearance.BorderSize = 0; b.BackColor = theme.Accent; b.ForeColor = theme.OnAccent;
                Theme.Round(b, theme.Px(6));
            }
            else if (kind == "outline")
            {
                b.FlatAppearance.BorderSize = 1; b.FlatAppearance.BorderColor = theme.Line;
                b.BackColor = theme.Card; b.ForeColor = theme.Ink;
                Theme.Round(b, theme.Px(6));
            }
            else
            {
                b.FlatAppearance.BorderSize = 0; b.BackColor = theme.Paper; b.ForeColor = theme.Ink;
            }
            b.MouseEnter += delegate
            {
                b.BackColor = kind == "accent" ? theme.AccentHover : theme.Hover;
            };
            b.MouseLeave += delegate
            {
                b.BackColor = kind == "accent" ? theme.Accent : (kind == "quiet" ? theme.Paper : theme.Card);
            };
            Controls.Add(b);
            return b;
        }

        /// Buttons along the bottom right, below everything drawn so far.
        /// The text is added before them and so lies in front of them: a long
        /// message (an entry with its fields, a URI and notes) must grow the
        /// window, never run into them. A short one keeps the 200 px the window
        /// opens with.
        private void Place(int below, params Button[] buttons)
        {
            int top = 0;
            foreach (var b in buttons) top = Math.Max(top, b.Top);
            int y = Math.Max(Math.Max(top, below + theme.Px(20)), ClientSize.Height - theme.Px(24) - theme.Px(34));
            int x = ClientSize.Width - theme.Px(24);
            for (int i = buttons.Length - 1; i >= 0; i--)
            {
                buttons[i].Left = x - buttons[i].Width;
                buttons[i].Top = y;
                x = buttons[i].Left - theme.Px(8);
            }
            ClientSize = new Size(theme.Px(460), y + theme.Px(34) + theme.Px(24));
        }

        private void Build()
        {
            var label = AddText();
            if (request.Kind == "confirm")
            {
                var allow = NewButton(request.Allow, DialogResult.OK, "outline");
                var deny = NewButton(request.Deny, DialogResult.Cancel, "outline");
                allow.Click += delegate { Accepted = true; };
                AcceptButton = deny; CancelButton = deny;
                Place(label.Bottom, deny, allow);
                Shown += delegate { Native.ToFront(Handle); deny.Focus(); };
                FormClosed += delegate { if (DialogResult != DialogResult.OK) Cancelled = true; };
                return;
            }

            bool secret = request.Kind == "password" && request.Mask;
            bool reveal = secret && request.Reveal;
            field = new Panel();
            field.BackColor = theme.Line;
            field.Left = theme.Px(24); field.Top = label.Bottom + theme.Px(12);
            field.Width = theme.Px(412); field.Height = theme.Px(40);
            Theme.Round(field, theme.Px(6));
            Controls.Add(field);

            inner = new Panel();
            inner.BackColor = theme.Card;
            inner.Dock = DockStyle.Fill;
            inner.Padding = new Padding(theme.Px(1));
            inner.SizeChanged += delegate { Theme.Round(inner, theme.Px(5)); LayoutField(); };
            field.Controls.Add(inner);

            box = new TextBox();
            box.Name = "value";
            box.Font = theme.Font(11);
            box.BorderStyle = BorderStyle.None;
            box.AutoSize = false;
            box.BackColor = theme.Card;
            box.ForeColor = secret ? theme.Card : theme.Ink;
            box.Height = box.PreferredHeight;
            box.TextChanged += delegate { UpdateMask(); };
            box.GotFocus += delegate { if (caret != null) caret.Visible = secret && !revealed; field.BackColor = theme.Accent; };
            box.LostFocus += delegate { if (caret != null) caret.Visible = false; field.BackColor = theme.Line; };
            inner.Controls.Add(box);

            if (secret)
            {
                mask = new Label();
                mask.BackColor = theme.Card; mask.Font = theme.Font(12); mask.ForeColor = theme.Ink;
                mask.TextAlign = ContentAlignment.MiddleLeft;
                mask.Padding = new Padding(theme.Px(12), 0, 0, 0);
                mask.Click += delegate { box.Focus(); };
                inner.Controls.Add(mask);

                caret = new Label();
                caret.BackColor = theme.Ink; caret.Width = Math.Max(1, theme.Px(1)); caret.Height = theme.Px(18);
                caret.Visible = false;
                inner.Controls.Add(caret);
                // Controls.Add puts a control at the BACK: bring the mask and the
                // caret in front of the box, or the box paints over them.
                mask.BringToFront(); caret.BringToFront();

                if (!reveal) goto buttons;
                show = new LinkLabel();
                show.Text = request.Show;
                show.Font = theme.Font(9.5);
                // A LinkLabel draws its text in ForeColor until it is visited, whatever
                // LinkColor says: both are set, or the link is black on a dark window.
                show.LinkColor = theme.Accent; show.ActiveLinkColor = theme.AccentHover;
                show.VisitedLinkColor = theme.Accent; show.ForeColor = theme.Accent;
                show.LinkBehavior = LinkBehavior.HoverUnderline;
                show.AutoSize = true;
                show.LinkClicked += delegate { revealed = !revealed; Look(); };
                Controls.Add(show);
                show.BringToFront(); // after the field, or the field paints over it
                show.Left = field.Right - show.PreferredWidth - theme.Px(2);
                show.Top = field.Bottom + theme.Px(10);

                blink = new Timer(); blink.Interval = 530;
                blink.Tick += delegate { if (box.Focused && !revealed) caret.Visible = !caret.Visible; };
                blink.Start();
            }

            buttons:
            var cancel = NewButton(request.Cancel, DialogResult.Cancel, "quiet");
            var ok = NewButton(request.Ok, DialogResult.OK, "accent");
            ok.Click += delegate { Accepted = true; };
            AcceptButton = ok; CancelButton = cancel;
            int bottom = (secret && show != null ? show.Bottom : field.Bottom) + theme.Px(20);
            ClientSize = new Size(theme.Px(460), bottom + theme.Px(34) + theme.Px(24));
            int x = ClientSize.Width - theme.Px(24);
            for (int i = 1; i >= 0; i--)
            {
                var b = i == 0 ? cancel : ok;
                b.Left = x - b.Width; b.Top = bottom;
                x = b.Left - theme.Px(8);
            }
            Shown += delegate { Native.ToFront(Handle); LayoutField(); box.Focus(); };
            FormClosed += delegate
            {
                if (blink != null) blink.Stop();
                Value = box.Text;
                Cancelled = DialogResult != DialogResult.OK;
            };
        }

        private void LayoutField()
        {
            if (box == null) return;
            box.Left = inner.Padding.Left;
            box.Top = (inner.ClientSize.Height - box.Height) / 2;
            box.Width = inner.ClientSize.Width - inner.Padding.Horizontal;
            if (mask != null) { mask.Bounds = inner.ClientRectangle; mask.BringToFront(); caret.BringToFront(); }
            UpdateMask();
        }

        private void Look()
        {
            if (box == null) return;
            bool secret = request.Kind == "password" && request.Mask;
            box.ForeColor = (revealed || !secret) ? theme.Ink : theme.Card;
            mask.Visible = secret && !revealed;
            if (caret != null) caret.Visible = box.Focused && secret && !revealed;
            UpdateMask();
        }

        private void UpdateMask()
        {
            if (caret == null || mask == null) return;
            var sb = new StringBuilder();
            for (int i = 0; i < box.TextLength; i++) sb.Append("● ");
            mask.Text = sb.ToString().TrimEnd();
            string typed = mask.Text.Length > 0 ? mask.Text + " " : "";
            int width = TextRenderer.MeasureText(typed, mask.Font).Width;
            caret.Left = mask.Left + Math.Min(mask.Padding.Left + width, Math.Max(0, mask.Width - caret.Width));
            caret.Top = mask.Top + (mask.Height - caret.Height) / 2;
        }
    }

    internal static class Program
    {
        /// The answer as UTF-8 bytes on the real stdout: whichever way the console
        /// is set, what leaves this program is UTF-8.
        private static void WriteUtf8(string text)
        {
            var bytes = new UTF8Encoding(false).GetBytes(text);
            using (var stdout = Console.OpenStandardOutput())
            {
                stdout.Write(bytes, 0, bytes.Length);
                stdout.Flush();
            }
        }

        [STAThread]
        private static int Main(string[] args)
        {
            if (args.Length > 0 && args[0] == "--probe")
            {
                // "Is there a screen to put a window on?" — the CLI asks this
                // before it decides between a window and the host's prompt.
                WriteUtf8(Theme.OnScreen() ? "on" : "off");
                return 0;
            }

            // The bytes as they are: on .NET Framework a console stream decodes
            // through the console's code page (936 here), which turns UTF-8 into
            // replacement characters before the parser ever sees it. Reading the
            // underlying FileStream skips that, and UTF-8 does the rest.
            string input;
            using (var raw = Console.OpenStandardInput())
            using (var buffer = new MemoryStream())
            {
                raw.CopyTo(buffer);
                input = Encoding.UTF8.GetString(buffer.ToArray());
            }
            var request = Request.Parse(input);
            Application.EnableVisualStyles();
            var theme = Theme.Read();
            var answer = new StringBuilder();
            if (!Theme.OnScreen())
            {
                WriteUtf8("{\"on\":\"\"}");
                return 0;
            }
            var dialog = new Dialog(theme, request);
            var result = dialog.ShowDialog();
            // The result is what counts: a click, Enter on the default button and a
            // test that sets it directly all end with DialogResult.OK.
            answer.Append("{\"ok\":").Append(result == DialogResult.OK ? "true" : "false");
            answer.Append(",\"cancelled\":").Append(dialog.Cancelled ? "true" : "false");
            answer.Append(",\"value\":").Append(Json.Quote(dialog.Value));
            answer.Append(",\"on\":\"a screen\"}");
            // Bytes, not Console.Out: that encodes with the console's code page too,
            // which is not UTF-8 on a Chinese Windows.
            WriteUtf8(answer.ToString());
            return 0;
        }
    }
}
