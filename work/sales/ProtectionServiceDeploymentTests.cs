using System;
internal static class ProtectionServiceDeploymentTests
{
    private sealed class R : IProtectionServiceDeploymentRunner { internal string Path; internal string Args; internal P Probe; public int Run(string p,string a){Path=p;Args=a;if(Probe!=null)Probe.Running=true;return 0;} }
    private sealed class P : IProtectionServiceDeploymentProbe { internal bool Running; internal int Calls; public bool IsRunning(string n){Calls++;return Running;} }
    internal static void Run(){var r=new R();var p=new P();r.Probe=p; var dir=System.IO.Path.Combine(System.IO.Path.GetTempPath(),"ClaudeEnvDeploy"); System.IO.Directory.CreateDirectory(dir); var setup=System.IO.Path.Combine(dir,"ClaudeEnv","ClaudeEnvProtectionSetup.exe"); System.IO.Directory.CreateDirectory(System.IO.Path.GetDirectoryName(setup)); System.IO.File.WriteAllText(setup,"fixture"); ProtectionServiceDeployment.EnsureInstalled(r,p,dir); Check(r.Path==setup&&r.Args=="install-protection-service"&&p.Calls==1,"fixed setup path/action and readiness"); var fail=Expect(()=>ProtectionServiceDeployment.EnsureInstalled(new R(),new P(),System.IO.Path.Combine(dir,"missing"))); Check(fail is InvalidOperationException,"missing setup fails closed"); }
    private static Exception Expect(Action a){try{a();}catch(Exception e){return e;}throw new InvalidOperationException("expected failure");}
    private static void Check(bool c,string m){if(!c)throw new InvalidOperationException(m);}
}
