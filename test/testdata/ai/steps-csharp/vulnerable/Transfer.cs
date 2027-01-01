using System.ComponentModel.DataAnnotations;

public class Transfer
{
    public int Id { get; set; }
    public decimal Amount { get; set; }
    public string To { get; set; } = "";
    public string CreatedBy { get; set; } = "";
    public string? ApprovedBy { get; set; }
    [ConcurrencyCheck] public string State { get; set; } = "waiting";
}

public record NewTransfer([Range(1, 1000000)] decimal Amount, string To);
