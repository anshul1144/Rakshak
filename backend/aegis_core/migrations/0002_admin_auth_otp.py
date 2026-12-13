from django.db import migrations, models


class Migration(migrations.Migration):

    dependencies = [
        ('aegis_core', '0001_initial'),
    ]

    operations = [
        migrations.AddField(
            model_name='consoleuser',
            name='email',
            field=models.CharField(blank=True, default='', max_length=255),
        ),
        migrations.AddField(
            model_name='consoleuser',
            name='mobile',
            field=models.CharField(blank=True, default='', max_length=32),
        ),
        migrations.CreateModel(
            name='OTPChallenge',
            fields=[
                ('id', models.BigAutoField(auto_created=True, primary_key=True, serialize=False, verbose_name='ID')),
                ('challenge_id', models.CharField(max_length=64, unique=True)),
                ('username', models.CharField(max_length=150)),
                ('channel', models.CharField(default='email', max_length=20)),
                ('target', models.CharField(max_length=255)),
                ('otp_code', models.CharField(max_length=12)),
                ('expires_at', models.FloatField()),
                ('attempts', models.IntegerField(default=0)),
                ('verified', models.BooleanField(default=False)),
                ('created_at', models.DateTimeField(auto_now_add=True)),
            ],
        ),
    ]
