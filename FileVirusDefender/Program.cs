using FileVirusDefender.Services;

var builder = WebApplication.CreateBuilder(args);

// Add services to the container.
builder.Services.AddControllers();
builder.Services.AddEndpointsApiExplorer();
builder.Services.AddSwaggerGen();

// HttpClient və bizim Skan Xidmətimizi qeydiyyatdan keçiririk
builder.Services.AddHttpClient();
builder.Services.AddScoped<IFileScanService, FileScanService>();

// CORS Siyasəti - Telefon və fərqli portlardan gələn veb sorğuları qəbul etmək üçün
builder.Services.AddCors(options =>
{
    options.AddPolicy("AllowAll", policy =>
    {
        policy.AllowAnyOrigin()
              .AllowAnyMethod()
              .AllowAnyHeader();
    });
});

builder.Services.Configure<Microsoft.AspNetCore.Http.Features.FormOptions>(options =>
{
    options.ValueLengthLimit = int.MaxValue;
    options.MultipartBodyLengthLimit = int.MaxValue; // Maksimum fayl ölçüsünü limitsiz edirik (və ya bura bayt cinsindən limit qoya bilərsən)
    options.MemoryBufferThreshold = int.MaxValue;
});

var app = builder.Build();

// Configure the HTTP request pipeline.
if (app.Environment.IsDevelopment())
{
    app.UseSwagger();
    app.UseSwaggerUI();
}

app.UseCors("AllowAll"); // CORS Aktivləşdirilir

app.UseAuthorization();
app.MapControllers();

app.Run();