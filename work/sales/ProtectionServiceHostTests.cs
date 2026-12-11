using System;
using System.Collections.Generic;
using System.Reflection;
using System.Runtime.Remoting.Messaging;
using System.Runtime.Remoting.Proxies;
using System.Runtime.ExceptionServices;

internal static class ProtectionServiceHostTests
{
    private sealed class RuntimeFake : RealProxy
    {
        internal readonly List<string> Calls = new List<string>();
        internal string Fail;

        internal RuntimeFake(Type interfaceType) : base(interfaceType) { }

        public override IMessage Invoke(IMessage message)
        {
            var call = (IMethodCallMessage)message;
            Calls.Add(call.MethodName);
            if (call.MethodName == Fail)
                return new ReturnMessage(new InvalidOperationException("Injected service runtime " + Fail + " failure."), call);
            if (call.MethodName != "Start" && call.MethodName != "Stop")
                throw new MissingMethodException("Unexpected service runtime call: " + call.MethodName);
            return new ReturnMessage(null, null, 0, call.LogicalCallContext, call);
        }
    }

    internal static void Run(string serviceImagePath)
    {
        var assembly = Assembly.GetExecutingAssembly();
        var service = assembly.GetType("ProtectionService", false);
        var runtime = assembly.GetType("IProtectionServiceRuntime", false);
        Check(service != null && runtime != null, "production API missing: ProtectionService or runtime contract");
        Check(service.BaseType != null && service.BaseType.FullName == "System.ServiceProcess.ServiceBase",
            "the customer protection host must derive from ServiceBase");

        var constructor = service.GetConstructor(BindingFlags.Instance | BindingFlags.Public | BindingFlags.NonPublic,
            null, new[] { runtime }, null);
        Check(constructor != null, "ProtectionService must accept the runtime boundary");
        var onStart = service.GetMethod("OnStart", BindingFlags.Instance | BindingFlags.NonPublic);
        var onStop = service.GetMethod("OnStop", BindingFlags.Instance | BindingFlags.NonPublic);
        Check(onStart != null && onStop != null, "ProtectionService startup and stop hooks are missing");

        var runtimeFake = new RuntimeFake(runtime);
        var hosted = constructor.Invoke(new[] { runtimeFake.GetTransparentProxy() });
        Check((string)Property(hosted, "ServiceName") == "ClaudeEnvProtection", "service host uses the fixed SCM identity");
        Check((bool)Property(hosted, "CanStop") && (bool)Property(hosted, "CanShutdown"),
            "service host supports explicit stop and system shutdown cleanup");
        Invoke(onStart, hosted, new object[] { new string[0] });
        Invoke(onStop, hosted);
        Check(runtimeFake.Calls.Count == 2 && runtimeFake.Calls[0] == "Start" && runtimeFake.Calls[1] == "Stop",
            "ServiceBase callbacks delegate startup recovery before clean stop");

        runtimeFake = new RuntimeFake(runtime) { Fail = "Start" };
        hosted = constructor.Invoke(new[] { runtimeFake.GetTransparentProxy() });
        var startFailure = Expect<InvalidOperationException>(
            () => Invoke(onStart, hosted, new object[] { new string[0] }),
            "startup recovery failure must fail service startup");
        Check(startFailure.Message.Contains("Injected service runtime Start failure"),
            "service startup preserves the recovery failure reason");
        Check(runtimeFake.Calls.Count == 1 && runtimeFake.Calls[0] == "Start",
            "service startup failure does not report readiness or stop through the runtime");

        runtimeFake = new RuntimeFake(runtime);
        hosted = constructor.Invoke(new[] { runtimeFake.GetTransparentProxy() });
        Expect<InvalidOperationException>(() => Invoke(onStart, hosted,
            new object[] { new[] { "caller-selected-recovery-action" } }),
            "the service refuses caller-supplied startup actions");
        Check(runtimeFake.Calls.Count == 0, "unknown service arguments are rejected before runtime recovery");

        if (!String.IsNullOrEmpty(serviceImagePath)) VerifyServiceImage(serviceImagePath);
    }

    private static void VerifyServiceImage(string path)
    {
        var image = Assembly.LoadFile(System.IO.Path.GetFullPath(path));
        var entryPoint = image.EntryPoint;
        Check(entryPoint != null && entryPoint.DeclaringType.FullName == "ProtectionServiceExecutable",
            "the separately built service image has the Windows service dispatcher entry point");
        var hostedService = image.GetType("ProtectionService", true);
        Check(hostedService.BaseType != null && hostedService.BaseType.FullName == "System.ServiceProcess.ServiceBase",
            "the separately built image contains a ServiceBase implementation");
        Check(image.GetType("WindowsProtectionServiceRuntime", true) != null,
            "the separately built service image contains startup recovery wiring");
    }

    private static object Invoke(MethodInfo method, object target, params object[] arguments)
    {
        try { return method.Invoke(target, arguments); }
        catch (TargetInvocationException error)
        {
            ExceptionDispatchInfo.Capture(error.InnerException).Throw();
            throw;
        }
    }

    private static T Expect<T>(Action action, string message) where T : Exception
    {
        try { action(); }
        catch (T error) { return error; }
        throw new InvalidOperationException(message);
    }

    private static object Property(object target, string name)
    {
        var property = target.GetType().GetProperty(name, BindingFlags.Instance | BindingFlags.Public);
        Check(property != null && property.GetGetMethod() != null, "service property is missing: " + name);
        return property.GetValue(target, null);
    }

    private static void Check(bool condition, string message)
    {
        if (!condition) throw new InvalidOperationException(message);
    }
}
