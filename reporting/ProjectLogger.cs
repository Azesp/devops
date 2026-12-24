using System;
using System.IO;
using System.Text.Json;
using System.Collections.Generic;
using Microsoft.Build.Framework;

public sealed class ProjectLogger : ILogger
{
    public LoggerVerbosity Verbosity { get; set; }
    public string Parameters { get; set; }
    private readonly Dictionary<(int, int), ProjectStartedEventArgs> starts = new();
    private void Write(object data) => File.AppendAllText(Parameters, JsonSerializer.Serialize(data) + "\n");
    private static (int, int) Key(BuildEventArgs e) =>
        (e.BuildEventContext.NodeId, e.BuildEventContext.ProjectContextId);

    public void Initialize(IEventSource events)
    {
        events.ProjectStarted += (_, e) => starts[Key(e)] = e;
        events.ProjectFinished += (_, e) =>
        {
            var start = starts[Key(e)];
            starts.Remove(Key(e));
            string framework = null;
            start.GlobalProperties?.TryGetValue("TargetFramework", out framework);
            Write(new { kind = "project", project = e.ProjectFile, targets = start.TargetNames,
                        framework, success = e.Succeeded, durationMs = (e.Timestamp - start.Timestamp).TotalMilliseconds });
        };
        events.ErrorRaised += (_, e) => Write(new { kind = "error", project = e.ProjectFile, file = e.File,
            line = e.LineNumber, column = e.ColumnNumber, code = e.Code, message = e.Message });
        events.WarningRaised += (_, e) => Write(new { kind = "warning", project = e.ProjectFile, file = e.File,
            line = e.LineNumber, column = e.ColumnNumber, code = e.Code, message = e.Message });
        events.BuildFinished += (_, e) => Write(new { kind = "finish", success = e.Succeeded, pending = starts.Count });
    }
    public void Shutdown() { }
}
