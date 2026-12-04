// L4D2 Local Co-op setup: window. WPF from a XAML string (XamlReader; the .NET Framework csc has no XAML compiler).
// One borderless dark window, pages swapped in place: Setup (not installed), Manage (installed: launch, repair,
// uninstall), Confirm (uninstall), Busy (progress + log), Done.
using System;
using System.IO;
using System.Threading.Tasks;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Shapes;
using Path = System.Windows.Shapes.Path;

namespace L4D2LocalCoop
{
    public static class Ui
    {
        const string Xaml = @"
<Window xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'
        xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'
        Title='L4D2 Local Co-op Setup' Width='600' Height='520' WindowStyle='None' AllowsTransparency='True'
        Background='Transparent' ResizeMode='NoResize' WindowStartupLocation='CenterScreen'
        FontFamily='Segoe UI Variable Text, Segoe UI' FontSize='13' Foreground='#E6E8EB'
        TextOptions.TextFormattingMode='Display' UseLayoutRounding='True'>
  <Window.Resources>
    <SolidColorBrush x:Key='Accent' Color='#E0393E'/>
    <SolidColorBrush x:Key='AccentHover' Color='#F04A4F'/>
    <SolidColorBrush x:Key='Surface' Color='#1B1E24'/>
    <SolidColorBrush x:Key='Line' Color='#2C313A'/>
    <SolidColorBrush x:Key='Muted' Color='#969CA6'/>

    <Style x:Key='Btn' TargetType='Button'>
      <Setter Property='Foreground' Value='#E6E8EB'/>
      <Setter Property='Background' Value='#262A32'/>
      <Setter Property='BorderBrush' Value='#323844'/>
      <Setter Property='Padding' Value='18,8'/>
      <Setter Property='Cursor' Value='Hand'/>
      <Setter Property='FontWeight' Value='SemiBold'/>
      <Setter Property='Template'>
        <Setter.Value>
          <ControlTemplate TargetType='Button'>
            <Border x:Name='b' Background='{TemplateBinding Background}' BorderBrush='{TemplateBinding BorderBrush}'
                    BorderThickness='1' CornerRadius='7' Padding='{TemplateBinding Padding}'>
              <ContentPresenter HorizontalAlignment='Center' VerticalAlignment='Center'/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='b' Property='Background' Value='#2F343E'/></Trigger>
              <Trigger Property='IsEnabled' Value='False'><Setter TargetName='b' Property='Opacity' Value='0.4'/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key='Primary' TargetType='Button' BasedOn='{StaticResource Btn}'>
      <Setter Property='Background' Value='{StaticResource Accent}'/>
      <Setter Property='BorderBrush' Value='{StaticResource Accent}'/>
      <Setter Property='Foreground' Value='White'/>
      <Setter Property='Template'>
        <Setter.Value>
          <ControlTemplate TargetType='Button'>
            <Border x:Name='b' Background='{TemplateBinding Background}' CornerRadius='7' Padding='{TemplateBinding Padding}'>
              <ContentPresenter HorizontalAlignment='Center' VerticalAlignment='Center'/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='b' Property='Background' Value='{StaticResource AccentHover}'/></Trigger>
              <Trigger Property='IsEnabled' Value='False'><Setter TargetName='b' Property='Opacity' Value='0.35'/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key='Danger' TargetType='Button' BasedOn='{StaticResource Btn}'>
      <Setter Property='Foreground' Value='#FF7B7F'/>
      <Setter Property='Background' Value='Transparent'/>
      <Setter Property='BorderBrush' Value='#5A2A2D'/>
    </Style>
    <Style x:Key='Chrome' TargetType='Button'>
      <Setter Property='Foreground' Value='#969CA6'/>
      <Setter Property='Width' Value='40'/>
      <Setter Property='Height' Value='34'/>
      <Setter Property='Cursor' Value='Hand'/>
      <Setter Property='Template'>
        <Setter.Value>
          <ControlTemplate TargetType='Button'>
            <Border x:Name='b' Background='Transparent' CornerRadius='6'>
              <ContentPresenter HorizontalAlignment='Center' VerticalAlignment='Center'/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='b' Property='Background' Value='#262A32'/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType='TextBox'>
      <Setter Property='Foreground' Value='#E6E8EB'/>
      <Setter Property='CaretBrush' Value='#E6E8EB'/>
      <Setter Property='SelectionBrush' Value='#E0393E'/>
      <Setter Property='Template'>
        <Setter.Value>
          <ControlTemplate TargetType='TextBox'>
            <Border x:Name='b' Background='#121418' BorderBrush='#2C313A' BorderThickness='1' CornerRadius='7' Padding='10,8'>
              <ScrollViewer x:Name='PART_ContentHost' VerticalAlignment='Center'/>
            </Border>
            <ControlTemplate.Triggers>
              <Trigger Property='IsKeyboardFocused' Value='True'><Setter TargetName='b' Property='BorderBrush' Value='#E0393E'/></Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style TargetType='CheckBox'>
      <Setter Property='Foreground' Value='#E6E8EB'/>
      <Setter Property='Cursor' Value='Hand'/>
      <Setter Property='Margin' Value='0,0,0,10'/>
      <Setter Property='Template'>
        <Setter.Value>
          <ControlTemplate TargetType='CheckBox'>
            <StackPanel Orientation='Horizontal' Background='Transparent'>
              <Border x:Name='box' Width='18' Height='18' CornerRadius='5' BorderThickness='1' BorderBrush='#3A404B' Background='#121418'>
                <Path x:Name='tick' Data='M 4 9 L 7.5 12.5 L 14 5.5' Stroke='White' StrokeThickness='2' Visibility='Collapsed'
                      StrokeStartLineCap='Round' StrokeEndLineCap='Round' StrokeLineJoin='Round'/>
              </Border>
              <ContentPresenter Margin='10,0,0,0' VerticalAlignment='Center'/>
            </StackPanel>
            <ControlTemplate.Triggers>
              <Trigger Property='IsChecked' Value='True'>
                <Setter TargetName='box' Property='Background' Value='#E0393E'/>
                <Setter TargetName='box' Property='BorderBrush' Value='#E0393E'/>
                <Setter TargetName='tick' Property='Visibility' Value='Visible'/>
              </Trigger>
            </ControlTemplate.Triggers>
          </ControlTemplate>
        </Setter.Value>
      </Setter>
    </Style>
    <Style x:Key='H1' TargetType='TextBlock'>
      <Setter Property='FontSize' Value='22'/>
      <Setter Property='FontWeight' Value='SemiBold'/>
      <Setter Property='FontFamily' Value='Segoe UI Variable Display, Segoe UI'/>
    </Style>
    <Style x:Key='Sub' TargetType='TextBlock'>
      <Setter Property='Foreground' Value='{StaticResource Muted}'/>
      <Setter Property='TextWrapping' Value='Wrap'/>
      <Setter Property='Margin' Value='0,4,0,0'/>
    </Style>
    <Style x:Key='Label' TargetType='TextBlock'>
      <Setter Property='Foreground' Value='{StaticResource Muted}'/>
      <Setter Property='FontSize' Value='11'/>
      <Setter Property='FontWeight' Value='SemiBold'/>
      <Setter Property='Margin' Value='0,0,0,8'/>
    </Style>
  </Window.Resources>

  <Border Background='#13151A' BorderBrush='#2A2F38' BorderThickness='1' CornerRadius='12'>
    <Grid>
      <Grid.RowDefinitions>
        <RowDefinition Height='44'/>
        <RowDefinition Height='*'/>
      </Grid.RowDefinitions>

      <!-- title bar -->
      <Grid x:Name='TitleBar' Background='Transparent'>
        <StackPanel Orientation='Horizontal' VerticalAlignment='Center' Margin='16,0,0,0'>
          <Border Width='22' Height='22' CornerRadius='6' Background='{StaticResource Accent}'>
            <TextBlock Text='4' FontWeight='Bold' FontSize='13' Foreground='White' HorizontalAlignment='Center' VerticalAlignment='Center'/>
          </Border>
          <TextBlock Text='L4D2 Local Co-op' Margin='10,0,0,0' VerticalAlignment='Center' FontWeight='SemiBold'/>
          <TextBlock x:Name='VersionText' Margin='8,0,0,0' VerticalAlignment='Center' Foreground='#6B717C' FontSize='12'/>
        </StackPanel>
        <StackPanel Orientation='Horizontal' HorizontalAlignment='Right' Margin='0,0,6,0'>
          <Button x:Name='GitHubBtn' Style='{StaticResource Chrome}' Width='Auto' Margin='0,0,4,0'
                  ToolTip='Local Co-op is free. Official page and downloads on GitHub.' AutomationProperties.Name='Open the GitHub page'>
            <StackPanel Orientation='Horizontal' Margin='10,0'>
              <Viewbox Width='15' Height='15'>
                <Path Fill='#969CA6' Data='M 8 0 C 12.42 0 16 3.58 16 8 A 8.013 8.013 0 0 1 10.55 15.59 c -0.4 0.08 -0.55 -0.17 -0.55 -0.38 c 0 -0.27 0.01 -1.13 0.01 -2.2 c 0 -0.75 -0.25 -1.23 -0.54 -1.48 c 1.78 -0.2 3.65 -0.88 3.65 -3.95 c 0 -0.88 -0.31 -1.59 -0.82 -2.15 c 0.08 -0.2 0.36 -1.02 -0.08 -2.12 c 0 0 -0.67 -0.22 -2.2 0.82 c -0.64 -0.18 -1.32 -0.27 -2 -0.27 c -0.68 0 -1.36 0.09 -2 0.27 c -1.53 -1.03 -2.2 -0.82 -2.2 -0.82 c -0.44 1.1 -0.16 1.92 -0.08 2.12 c -0.51 0.56 -0.82 1.28 -0.82 2.15 c 0 3.06 1.86 3.75 3.64 3.95 c -0.23 0.2 -0.44 0.55 -0.51 1.07 c -0.46 0.21 -1.61 0.55 -2.33 -0.66 c -0.15 -0.24 -0.6 -0.83 -1.23 -0.82 c -0.67 0.01 -0.27 0.38 0.01 0.53 c 0.34 0.19 0.73 0.9 0.82 1.13 c 0.16 0.45 0.68 1.31 2.69 0.94 c 0 0.67 0.01 1.3 0.01 1.49 c 0 0.21 -0.15 0.45 -0.55 0.38 A 7.995 7.995 0 0 1 0 8 C 0 3.58 3.58 0 8 0 Z'/>
              </Viewbox>
              <TextBlock Text='GitHub' Margin='7,0,0,0' VerticalAlignment='Center' Foreground='#969CA6' FontSize='12'/>
            </StackPanel>
          </Button>
          <Button x:Name='MinBtn' Style='{StaticResource Chrome}'>
            <Path Data='M 0 0 L 10 0' Stroke='#969CA6' StrokeThickness='1.2'/>
          </Button>
          <Button x:Name='CloseBtn' Style='{StaticResource Chrome}'>
            <Path Data='M 0 0 L 9 9 M 9 0 L 0 9' Stroke='#969CA6' StrokeThickness='1.2'/>
          </Button>
        </StackPanel>
      </Grid>

      <Grid Grid.Row='1' Margin='28,8,28,24'>

        <!-- Setup: not installed -->
        <Grid x:Name='PageSetup'>
          <Grid.RowDefinitions><RowDefinition Height='Auto'/><RowDefinition Height='*'/><RowDefinition Height='Auto'/></Grid.RowDefinitions>
          <StackPanel>
            <TextBlock Style='{StaticResource H1}' Text='Install Local Co-op'/>
            <TextBlock Style='{StaticResource Sub}' Text='Split screen for 2 to 4 players on one PC. Your game files are not changed.'/>
          </StackPanel>
          <StackPanel Grid.Row='1' Margin='0,22,0,0'>
            <TextBlock Style='{StaticResource Label}' Text='GAME FOLDER'/>
            <Grid>
              <Grid.ColumnDefinitions><ColumnDefinition Width='*'/><ColumnDefinition Width='Auto'/></Grid.ColumnDefinitions>
              <TextBox x:Name='PathBox'/>
              <Button x:Name='BrowseBtn' Grid.Column='1' Style='{StaticResource Btn}' Content='Browse' Margin='8,0,0,0'/>
            </Grid>
            <StackPanel Orientation='Horizontal' Margin='2,10,0,0'>
              <Ellipse x:Name='StatusDot' Width='8' Height='8' VerticalAlignment='Center'/>
              <TextBlock x:Name='StatusText' Margin='8,0,0,0' Foreground='{StaticResource Muted}' TextWrapping='Wrap'/>
            </StackPanel>
            <TextBlock Style='{StaticResource Label}' Text='SHORTCUTS' Margin='0,22,0,10'/>
            <CheckBox x:Name='DesktopBox' Content='Desktop shortcut' IsChecked='True'/>
            <CheckBox x:Name='MenuBox' Content='Start menu shortcuts' IsChecked='True'/>
            <Border Background='{StaticResource Surface}' BorderBrush='{StaticResource Line}' BorderThickness='1' CornerRadius='8' Padding='14,12' Margin='0,8,0,0'>
              <StackPanel>
                <TextBlock TextWrapping='Wrap' Foreground='{StaticResource Muted}' LineHeight='19'>
                  <Run Foreground='#E6E8EB' Text='Local Co-op is a free, non-commercial fan project.'/> It is not affiliated with
                  or endorsed by Valve, and it is provided as is, without warranty. If you paid for it, you were scammed.
                </TextBlock>
                <TextBlock TextWrapping='Wrap' Foreground='{StaticResource Muted}' LineHeight='19' Margin='0,8,0,0'>
                  It starts the game with VAC off (<Run Foreground='#E6E8EB' Text='-insecure'/>), so you cannot join
                  VAC-secured servers in that session. Playing through Steam as usual is not affected.
                </TextBlock>
                <CheckBox x:Name='AgreeBox' Content='I understand and agree' Margin='0,10,0,0'/>
              </StackPanel>
            </Border>
          </StackPanel>
          <StackPanel Grid.Row='2' Orientation='Horizontal' HorizontalAlignment='Right'>
            <Button x:Name='InstallBtn' Style='{StaticResource Primary}' Content='Install' MinWidth='120'/>
          </StackPanel>
        </Grid>

        <!-- Manage: installed -->
        <Grid x:Name='PageManage' Visibility='Collapsed'>
          <Grid.RowDefinitions><RowDefinition Height='Auto'/><RowDefinition Height='*'/><RowDefinition Height='Auto'/></Grid.RowDefinitions>
          <StackPanel>
            <TextBlock Style='{StaticResource H1}' Text='Local Co-op is installed'/>
            <TextBlock x:Name='ManageSub' Style='{StaticResource Sub}'/>
          </StackPanel>
          <StackPanel Grid.Row='1' Margin='0,22,0,0'>
            <TextBlock Style='{StaticResource Label}' Text='GAME FOLDER'/>
            <Grid>
              <Grid.ColumnDefinitions><ColumnDefinition Width='*'/><ColumnDefinition Width='Auto'/></Grid.ColumnDefinitions>
              <TextBox x:Name='MPathBox'/>
              <Button x:Name='MBrowseBtn' Grid.Column='1' Style='{StaticResource Btn}' Content='Browse' Margin='8,0,0,0'/>
            </Grid>
            <StackPanel Orientation='Horizontal' Margin='2,10,0,0'>
              <Ellipse x:Name='MStatusDot' Width='8' Height='8' VerticalAlignment='Center'/>
              <TextBlock x:Name='MStatusText' Margin='8,0,0,0' Foreground='{StaticResource Muted}' TextWrapping='Wrap'/>
            </StackPanel>
            <TextBlock Style='{StaticResource Label}' Text='SHORTCUTS' Margin='0,22,0,10'/>
            <CheckBox x:Name='MDesktopBox' Content='Desktop shortcut'/>
            <CheckBox x:Name='MMenuBox' Content='Start menu shortcuts'/>
            <TextBlock Style='{StaticResource Sub}' Margin='0,6,0,0'
                       Text='Repair writes all mod files again and applies the folder and shortcut choices above.'/>
          </StackPanel>
          <Grid Grid.Row='2'>
            <Button x:Name='UninstallBtn' Style='{StaticResource Danger}' Content='Uninstall' HorizontalAlignment='Left'/>
            <StackPanel Orientation='Horizontal' HorizontalAlignment='Right'>
              <Button x:Name='RepairBtn' Style='{StaticResource Btn}' Content='Repair' Margin='0,0,8,0'/>
              <Button x:Name='LaunchBtn' Style='{StaticResource Primary}' Content='Launch' MinWidth='120'/>
            </StackPanel>
          </Grid>
        </Grid>

        <!-- Confirm uninstall -->
        <Grid x:Name='PageConfirm' Visibility='Collapsed'>
          <Grid.RowDefinitions><RowDefinition Height='Auto'/><RowDefinition Height='*'/><RowDefinition Height='Auto'/></Grid.RowDefinitions>
          <StackPanel>
            <TextBlock Style='{StaticResource H1}' Text='Uninstall Local Co-op?'/>
            <TextBlock Style='{StaticResource Sub}' Text='This removes the mod files, its shortcuts and its entry in Installed apps. Left 4 Dead 2 itself stays as it is.'/>
          </StackPanel>
          <StackPanel Grid.Row='2' Orientation='Horizontal' HorizontalAlignment='Right'>
            <Button x:Name='CancelBtn' Style='{StaticResource Btn}' Content='Cancel' Margin='0,0,8,0'/>
            <Button x:Name='ConfirmBtn' Style='{StaticResource Primary}' Content='Uninstall' MinWidth='120'/>
          </StackPanel>
        </Grid>

        <!-- Busy -->
        <Grid x:Name='PageBusy' Visibility='Collapsed'>
          <Grid.RowDefinitions><RowDefinition Height='Auto'/><RowDefinition Height='Auto'/><RowDefinition Height='*'/></Grid.RowDefinitions>
          <TextBlock x:Name='BusyTitle' Style='{StaticResource H1}'/>
          <ProgressBar x:Name='Bar' Grid.Row='1' Height='4' Margin='0,18,0,0' IsIndeterminate='True'
                       Foreground='{StaticResource Accent}' Background='#22262D' BorderThickness='0'/>
          <Border Grid.Row='2' Margin='0,18,0,0' Background='{StaticResource Surface}' BorderBrush='{StaticResource Line}'
                  BorderThickness='1' CornerRadius='8' Padding='14,10'>
            <ScrollViewer x:Name='LogScroll' VerticalScrollBarVisibility='Auto'>
              <TextBlock x:Name='LogText' Foreground='{StaticResource Muted}' FontFamily='Cascadia Mono, Consolas' FontSize='12' LineHeight='19'/>
            </ScrollViewer>
          </Border>
        </Grid>

        <!-- Done -->
        <Grid x:Name='PageDone' Visibility='Collapsed'>
          <Grid.RowDefinitions><RowDefinition Height='*'/><RowDefinition Height='Auto'/></Grid.RowDefinitions>
          <StackPanel VerticalAlignment='Center' HorizontalAlignment='Center'>
            <Border x:Name='DoneBadge' Width='56' Height='56' CornerRadius='28' HorizontalAlignment='Center'>
              <Path x:Name='DoneIcon' Stroke='White' StrokeThickness='3' StrokeStartLineCap='Round' StrokeEndLineCap='Round'
                    StrokeLineJoin='Round' HorizontalAlignment='Center' VerticalAlignment='Center'/>
            </Border>
            <TextBlock x:Name='DoneTitle' Style='{StaticResource H1}' HorizontalAlignment='Center' Margin='0,18,0,0'/>
            <TextBlock x:Name='DoneText' Style='{StaticResource Sub}' TextAlignment='Center' MaxWidth='440' Margin='0,8,0,0'/>
          </StackPanel>
          <StackPanel Grid.Row='1' Orientation='Horizontal' HorizontalAlignment='Right'>
            <Button x:Name='DoneCloseBtn' Style='{StaticResource Btn}' Content='Close' Margin='0,0,8,0'/>
            <Button x:Name='DoneLaunchBtn' Style='{StaticResource Primary}' Content='Launch' MinWidth='120'/>
          </StackPanel>
        </Grid>

      </Grid>
    </Grid>
  </Border>
</Window>";

        static Window w;
        static bool deleteRootOnExit;

        static T E<T>(string name) where T : class { return (T)w.FindName(name); }

        public static void Run(bool uninstall)
        {
            Application app = new Application();
            w = (Window)XamlReader.Parse(Xaml);
            E<TextBlock>("VersionText").Text = "v" + Core.Version;
            E<Grid>("TitleBar").MouseLeftButtonDown += delegate(object s, MouseButtonEventArgs e) { w.DragMove(); };
            E<Button>("GitHubBtn").Click += delegate { System.Diagnostics.Process.Start(Core.ProjectUrl); };
            E<Button>("MinBtn").Click += delegate { w.WindowState = WindowState.Minimized; };
            E<Button>("CloseBtn").Click += delegate { w.Close(); };
            E<Button>("DoneCloseBtn").Click += delegate { w.Close(); };
            E<Button>("DoneLaunchBtn").Click += delegate { LaunchAndClose(); };
            E<Button>("LaunchBtn").Click += delegate { LaunchAndClose(); };
            E<Button>("UninstallBtn").Click += delegate { Show("PageConfirm"); };
            E<Button>("CancelBtn").Click += delegate { ShowStart(); };
            E<Button>("ConfirmBtn").Click += delegate { DoUninstall(); };
            E<Button>("InstallBtn").Click += delegate { DoInstall(E<TextBox>("PathBox").Text, E<CheckBox>("DesktopBox"), E<CheckBox>("MenuBox"), "Installing"); };
            E<Button>("RepairBtn").Click += delegate { DoInstall(E<TextBox>("MPathBox").Text, E<CheckBox>("MDesktopBox"), E<CheckBox>("MMenuBox"), "Repairing"); };
            E<Button>("BrowseBtn").Click += delegate { Browse(E<TextBox>("PathBox")); };
            E<Button>("MBrowseBtn").Click += delegate { Browse(E<TextBox>("MPathBox")); };
            E<TextBox>("PathBox").TextChanged += delegate { Validate("PathBox", "StatusDot", "StatusText"); };
            E<TextBox>("MPathBox").TextChanged += delegate { Validate("MPathBox", "MStatusDot", "MStatusText"); };
            // Checked/Unchecked, not Click: screen readers and UI Automation toggle without a click
            E<CheckBox>("AgreeBox").Checked += delegate { Validate("PathBox", "StatusDot", "StatusText"); };
            E<CheckBox>("AgreeBox").Unchecked += delegate { Validate("PathBox", "StatusDot", "StatusText"); };
            w.Closed += delegate { if (deleteRootOnExit) Core.ScheduleRootDelete(); };

            if (Core.IsInstalled)
            {
                string saved = Core.SavedGamePath;
                E<TextBlock>("ManageSub").Text = "Version " + (Core.InstalledVersion ?? "?") + ". Start the game in split screen, or repair or remove the mod.";
                E<TextBox>("MPathBox").Text = saved ?? Core.DetectGame() ?? "";
                E<CheckBox>("MDesktopBox").IsChecked = Core.SavedFlag("Desktop", true);
                E<CheckBox>("MMenuBox").IsChecked = Core.SavedFlag("StartMenu", true);
                Show(uninstall ? "PageConfirm" : "PageManage");
            }
            else
            {
                E<TextBox>("PathBox").Text = Core.DetectGame() ?? "";
                Validate("PathBox", "StatusDot", "StatusText");
                Show("PageSetup");
            }
            app.Run(w);
        }

        static void ShowStart() { Show(Core.IsInstalled ? "PageManage" : "PageSetup"); }

        static void Show(string page)
        {
            foreach (string p in new[] { "PageSetup", "PageManage", "PageConfirm", "PageBusy", "PageDone" })
                E<Grid>(p).Visibility = p == page ? Visibility.Visible : Visibility.Collapsed;
        }

        static void Browse(TextBox box)
        {
            using (System.Windows.Forms.FolderBrowserDialog d = new System.Windows.Forms.FolderBrowserDialog())
            {
                d.Description = "Choose the Left 4 Dead 2 folder (the one with left4dead2.exe)";
                d.ShowNewFolderButton = false;
                if (Directory.Exists(box.Text)) d.SelectedPath = box.Text;
                if (d.ShowDialog() == System.Windows.Forms.DialogResult.OK) box.Text = d.SelectedPath;
            }
        }

        static readonly Brush Green = new SolidColorBrush(Color.FromRgb(0x3F, 0xB9, 0x50));
        static readonly Brush Amber = new SolidColorBrush(Color.FromRgb(0xD2, 0x99, 0x22));
        static readonly Brush Red = new SolidColorBrush(Color.FromRgb(0xE0, 0x39, 0x3E));

        // Status line under a folder box; also enables Install / Repair / Launch.
        static void Validate(string boxName, string dotName, string textName)
        {
            string dir = E<TextBox>(boxName).Text.Trim().TrimEnd('\\', '/');
            GameCheck c = Core.CheckGame(dir);
            Ellipse dot = E<Ellipse>(dotName); TextBlock t = E<TextBlock>(textName);
            if (c.State == GameState.Supported) { dot.Fill = Green; t.Text = "Left 4 Dead 2 found, supported version"; }
            else if (c.State == GameState.Unsupported)
            {
                dot.Fill = Amber;
                t.Text = "This game version is not supported yet (" + c.Detail + " differs). A game update may have changed it.";
            }
            else { dot.Fill = Red; t.Text = dir.Length == 0 ? "Game not found automatically. Choose the folder." : "Not a Left 4 Dead 2 folder (left4dead2.exe missing)."; }
            bool ok = c.State == GameState.Supported;
            if (boxName == "PathBox") E<Button>("InstallBtn").IsEnabled = ok && E<CheckBox>("AgreeBox").IsChecked == true;
            else { E<Button>("RepairBtn").IsEnabled = ok; E<Button>("LaunchBtn").IsEnabled = ok; }
        }

        static void Log(string line)
        {
            w.Dispatcher.Invoke(new Action(delegate
            {
                TextBlock t = E<TextBlock>("LogText");
                t.Text += (t.Text.Length > 0 ? "\n" : "") + line;
                E<ScrollViewer>("LogScroll").ScrollToEnd();
            }));
        }

        static void DoInstall(string path, CheckBox desktop, CheckBox menu, string verb)
        {
            string dir = path.Trim().TrimEnd('\\', '/');
            bool d = desktop.IsChecked == true, m = menu.IsChecked == true;
            Busy(verb + "...");
            Task.Factory.StartNew(delegate
            {
                try
                {
                    Core.Install(dir, d, m, Log);
                    Finish(true, verb == "Installing" ? "Installed" : "Repaired",
                           (d ? "Start it from the desktop shortcut \"L4D2 Local Co-op\". " : "") +
                           "Keep Steam running. In the game, pick LOCAL CO-OP in the main menu.", true);
                }
                catch (Exception ex) { Finish(false, verb == "Installing" ? "Install failed" : "Repair failed", ex.Message, false); }
            });
        }

        static void DoUninstall()
        {
            Busy("Uninstalling...");
            Task.Factory.StartNew(delegate
            {
                try
                {
                    deleteRootOnExit = Core.Uninstall(Log);
                    Finish(true, "Uninstalled", "Local Co-op was removed. Left 4 Dead 2 is unchanged.", false);
                }
                catch (Exception ex) { Finish(false, "Uninstall failed", ex.Message, false); }
            });
        }

        static void Busy(string title)
        {
            E<TextBlock>("BusyTitle").Text = title;
            E<TextBlock>("LogText").Text = "";
            Show("PageBusy");
        }

        static void Finish(bool ok, string title, string text, bool canLaunch)
        {
            w.Dispatcher.Invoke(new Action(delegate
            {
                E<Border>("DoneBadge").Background = ok ? Green : Red;
                E<Path>("DoneIcon").Data = Geometry.Parse(ok ? "M 0 9 L 7 16 L 20 2" : "M 0 0 L 14 14 M 14 0 L 0 14");
                E<TextBlock>("DoneTitle").Text = title;
                E<TextBlock>("DoneText").Text = text;
                E<Button>("DoneLaunchBtn").Visibility = canLaunch ? Visibility.Visible : Visibility.Collapsed;
                Show("PageDone");
            }));
        }

        static void LaunchAndClose()
        {
            try { Core.Launch(); w.Close(); }
            catch (Exception ex) { MessageBox.Show(w, ex.Message, Core.AppName); }
        }
    }
}
