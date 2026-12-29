using System.ComponentModel;
using System.ServiceProcess;

namespace SecretShadow.ServiceControl;

/// <summary>State of the engine Windows service as seen by the desktop app.</summary>
public enum EngineServiceState
{
    NotInstalled,
    Stopped,
    StartPending,
    StopPending,
    Running,
    Paused,
    PausedPending,
    ContinuePending,
    Unknown,
}

/// <summary>Raised when starting/stopping the service fails (e.g. access denied).</summary>
public sealed class EngineServiceException : Exception
{
    public EngineServiceException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>
/// Thin wrapper around the Service Control Manager for the SecretShadow engine
/// service. Read-only operations work for standard users; start/stop require
/// administrative rights and surface <see cref="EngineServiceException"/> otherwise.
/// </summary>
public sealed class EngineService
{
    private const int ErrorServiceDoesNotExist = 1060;

    public EngineService(string serviceName = "SecretShadowEngine")
    {
        if (string.IsNullOrWhiteSpace(serviceName))
        {
            throw new ArgumentException("Service name must not be empty.", nameof(serviceName));
        }

        ServiceName = serviceName;
    }

    public string ServiceName { get; }

    /// <summary>Current SCM state of the service.</summary>
    public EngineServiceState GetState()
    {
        try
        {
            using var controller = new ServiceController(ServiceName);
            return Map(controller.Status);
        }
        catch (InvalidOperationException)
        {
            return EngineServiceState.NotInstalled;
        }
        catch (Win32Exception ex) when (ex.NativeErrorCode == ErrorServiceDoesNotExist)
        {
            return EngineServiceState.NotInstalled;
        }
        catch (Win32Exception)
        {
            return EngineServiceState.Unknown;
        }
    }

    public bool IsInstalled() => GetState() != EngineServiceState.NotInstalled;

    /// <summary>Starts the service and waits until it reports Running.</summary>
    public void Start(TimeSpan timeout)
    {
        try
        {
            using var controller = new ServiceController(ServiceName);
            if (controller.Status == ServiceControllerStatus.Running)
            {
                return;
            }

            controller.Start();
            controller.WaitForStatus(ServiceControllerStatus.Running, timeout);
        }
        catch (InvalidOperationException ex)
        {
            throw new EngineServiceException($"Service '{ServiceName}' is not installed or cannot be started: {ex.Message}", ex);
        }
        catch (Win32Exception ex)
        {
            throw new EngineServiceException($"Starting service '{ServiceName}' failed: {ex.Message}", ex);
        }
        catch (System.ServiceProcess.TimeoutException ex)
        {
            throw new EngineServiceException($"Service '{ServiceName}' did not start within {timeout.TotalSeconds:0} s.", ex);
        }
    }

    /// <summary>Stops the service and waits until it reports Stopped.</summary>
    public void Stop(TimeSpan timeout)
    {
        try
        {
            using var controller = new ServiceController(ServiceName);
            if (controller.Status == ServiceControllerStatus.Stopped)
            {
                return;
            }

            if (!controller.CanStop)
            {
                throw new EngineServiceException($"Service '{ServiceName}' does not accept stop requests.", new InvalidOperationException("Cannot stop service."));
            }

            controller.Stop();
            controller.WaitForStatus(ServiceControllerStatus.Stopped, timeout);
        }
        catch (InvalidOperationException ex)
        {
            throw new EngineServiceException($"Stopping service '{ServiceName}' failed: {ex.Message}", ex);
        }
        catch (Win32Exception ex)
        {
            throw new EngineServiceException($"Stopping service '{ServiceName}' failed: {ex.Message}", ex);
        }
        catch (System.ServiceProcess.TimeoutException ex)
        {
            throw new EngineServiceException($"Service '{ServiceName}' did not stop within {timeout.TotalSeconds:0} s.", ex);
        }
    }

    private static EngineServiceState Map(ServiceControllerStatus status) => status switch
    {
        ServiceControllerStatus.Stopped => EngineServiceState.Stopped,
        ServiceControllerStatus.StartPending => EngineServiceState.StartPending,
        ServiceControllerStatus.StopPending => EngineServiceState.StopPending,
        ServiceControllerStatus.Running => EngineServiceState.Running,
        ServiceControllerStatus.Paused => EngineServiceState.Paused,
        ServiceControllerStatus.PausePending => EngineServiceState.PausedPending,
        ServiceControllerStatus.ContinuePending => EngineServiceState.ContinuePending,
        _ => EngineServiceState.Unknown,
    };
}
