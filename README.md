# 🪐 Órbita

Acesso remoto ao seu computador Windows pelo navegador. Você deixa o Órbita aberto no notebook e, de outro PC, entra num site protegido por senha para ver e usar a tela, transferir arquivos e acompanhar o estado da máquina.

Feito em Python puro: **não precisa instalar nenhuma biblioteca**.

## Recursos

**Sessão remota**
- Tela ao vivo, enviando só os pedaços da imagem que mudaram (economiza internet)
- Mouse completo: clique, duplo clique, botão direito e do meio, rodinha e arrastar
- Teclado direto, com acentos e atalhos, além de um menu de atalhos prontos (Gerenciador de Tarefas, Alt+Tab, Win+E…)
- Tela cheia com captura de teclado (no Chrome e no Edge, Alt+Tab e a tecla Windows vão para o computador remoto)
- Copiar e colar texto entre os dois computadores
- Escolha de monitor, quando há mais de uma tela
- Qualidade e fluidez ajustáveis, com indicador de imagens por segundo, tempo de resposta e consumo
- Captura de tela salva no computador de onde você acessa
- Energia: bloquear, suspender, reiniciar, desligar e cancelar

**Painel**
- Bateria, processador, memória, discos e tempo ligado
- Endereços de acesso (rede local e Tailscale)
- Indica se está rodando como administrador e se a área segura do Windows está ligada

**Arquivos**
- Navegar pelas unidades e pastas, baixar, enviar (inclusive arrastando) e criar pastas
- Disponível também como painel lateral dentro da sessão

**Segurança**
- Senha guardada com PBKDF2 (nunca em texto puro), sessões de 12 horas
- Bloqueio progressivo depois de 5 senhas erradas (5 min, 15 min, 45 min… até 24 h), por visitante
- Reconhece o IP real de quem acessa pelo Cloudflare Tunnel e marca o cookie como seguro no HTTPS
- Uma tentativa de senha conferida por vez, contra tentativas em massa
- Atende em IPv4 e IPv6
- Proteção contra comandos enviados por outros sites (cookie SameSite e cabeçalho próprio)
- Impede o computador de entrar em suspensão enquanto estiver aberto

## Como usar

1. Instale o [Python](https://www.python.org/downloads/) no computador que vai ser acessado. Na instalação, marque **"Add python.exe to PATH"**.
2. Baixe este repositório: botão verde **Code** → **Download ZIP** → extraia em uma pasta fixa (por exemplo, `C:\Orbita`).
3. Dê dois cliques em **`INICIAR.bat`** e crie sua senha.
4. Quando o Firewall do Windows perguntar, permita em **Redes privadas**.
5. No outro PC, abra no navegador o endereço que aparece na janela (por exemplo, `http://192.168.0.105:8080`).

Para acessar **de fora da rede de casa**, há dois caminhos:
- **Tailscale:** instale o [Tailscale](https://tailscale.com/download) nos dois computadores, com a mesma conta, e use o endereço que começa com `100.`.
- **Cloudflare Tunnel:** se você tem um domínio na Cloudflare, crie um túnel no computador acessado com a rota `HTTP → 127.0.0.1:8080` e acesse por `https://orbita.seudominio.com.br`.

O passo a passo completo está no [LEIA-ME.txt](LEIA-ME.txt).

## Arquivos

| Arquivo | Para que serve |
|---|---|
| `INICIAR.bat` | Abre o Órbita |
| `INICIAR-COMO-ADMIN.bat` | Abre como administrador (permite mexer em janelas de administrador) |
| `INICIAR-COM-O-WINDOWS.bat` | Faz o Órbita abrir sozinho quando o Windows liga (normal ou administrador) |
| `TROCAR-SENHA.bat` | Define uma nova senha |
| `DESLIGAR-AREA-SEGURA.bat` / `RELIGAR-AREA-SEGURA.bat` | Permite (ou volta a impedir) aceitar de longe a janela "Deseja permitir que este aplicativo faça alterações?" |
| `orbita.py` | O servidor |
| `web/index.html` | A interface |

Opções de linha de comando: `py orbita.py --porta 8090` e `py orbita.py --trocar-senha`.

## Limitações

- A sessão remota funciona só com o Órbita rodando no **Windows**. Em outros sistemas, funcionam o painel e os arquivos.
- Ctrl+Alt+Del não pode ser enviado (o Windows reserva essa combinação).
- Na tela de bloqueio, e com a área segura ligada, a imagem fica preta e o controle não funciona.
- Na rede local o tráfego não é criptografado. Para acesso externo, use o Tailscale ou o Cloudflare Tunnel em vez de abrir portas no roteador.

## Licença

[MIT](LICENSE)
