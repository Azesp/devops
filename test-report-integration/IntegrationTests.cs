using Xunit;

public class IntegrationTests
{
    [Fact]
    public void FileRoundTrip()
    {
        var path = System.IO.Path.GetTempFileName();
        try
        {
            System.IO.File.WriteAllText(path, "report");
            Assert.Equal("report", System.IO.File.ReadAllText(path));
        }
        finally
        {
            System.IO.File.Delete(path);
        }
    }
}
