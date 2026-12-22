# Changelog

Tudo o que muda no Hangar e que você, usando o painel, vai perceber.
O formato segue o [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/)
e as versões seguem o [Versionamento Semântico](https://semver.org/lang/pt-BR/).
Enquanto a versão começar com `0.`, uma versão nova pode mudar telas e
configurações.

As versões publicadas estão em
[Releases](https://github.com/JuniorCarlini/hangar/releases) e chegam ao
servidor pelo botão **Atualização** do painel.

## [Não lançado]

### Corrigido

- **Domínio novo sem certificado por meia hora**: se o cliente abria o site
  antes de criar o registro A (comum com a nuvem laranja do Cloudflare), o
  servidor guardava "não existe" por até 30 minutos e recusava o
  certificado com `dns_mismatch`; o site dava erro 525 nesse tempo. O
  endereço agora é perguntado direto aos nameservers do domínio, como já
  era o TXT de posse, e o certificado sai assim que o registro existe.

## [0.5.42] - 2026-11-23

### Alterado

- **Log do deploy em tela grande**: no histórico de deploys, "Log do deploy"
  abre o log inteiro na mesma janela grande dos logs do serviço, em vez de
  um quadro pequeno dentro da linha do tempo. Esc ou o botão do canto
  fecham.
- **Botão Logs sem recarregar a página**: abre a aba Logs dentro do painel
  lateral, como as outras ações, e põe os logs em tela cheia.

### Corrigido

- **Botão de deploy automático**: o texto "Desligar deploy automático"
  vazava para fora do botão. O rótulo ficou mais curto ("Desligar auto
  deploy"), os três botões da linha dividem o espaço pelo tamanho do texto
  e, se ainda faltar espaço, o texto é cortado com reticências dentro do
  botão.

## [0.5.41] - 2026-11-22

### Adicionado

- **URL de conexão para bancos feitos à mão**: um serviço criado a partir
  da imagem oficial do PostgreSQL, MySQL/MariaDB, MongoDB ou Redis/Valkey
  agora oferece `DATABASE_URL` (ou `MONGODB_URL`, `REDIS_URL`) montada com
  as variáveis dele, como os bancos de template já faziam. Quem se conecta
  a ele recebe um valor só, já marcado no conector, que acompanha quando a
  senha muda.
- **Largura do painel lateral**: arraste a borda esquerda do painel do
  serviço para alargar ou estreitar (duplo clique volta ao padrão), ou use
  a seta no topo para alternar entre normal e largo. A largura fica
  guardada no navegador.
- **Botão Logs** nas ações do serviço: abre os logs direto em tela cheia.
  Dentro do painel, os logs ocupam a altura disponível e podem ser
  esticados pelo canto.

### Alterado

- **Parar, iniciar, reiniciar e fazer deploy pelo painel** não recarregam
  mais a página: o painel fica aberto e só o conteúdo dele é atualizado.
- O botão **Conector** passou a se chamar **Conectar serviço**, e a aba
  Variáveis explica como ligar um banco ou outro serviço enquanto nenhum
  estiver ligado.
- **Dependências atualizadas**: Caddy, módulos Go (golang.org/x e outros) e
  as GitHub Actions do CI.

### Segurança

- **Go 1.27.4**: o painel passa a ser compilado com a versão que corrige a
  falha GO-2026-6859 no `net/http`.

## [0.5.40] - 2026-11-07

### Corrigido

- **Terminal do serviço com o ambiente da imagem**: o shell abria como
  shell de login, e o `/etc/profile` das imagens Debian trocava o `PATH`,
  perdendo o que a imagem pôs nele (um venv do Python em `/opt/venv/bin`,
  por exemplo). Com isso, `python manage.py` não achava o Django. Agora o
  terminal abre como o `docker exec`, o Portainer e o EasyPanel: interativo,
  sem login, com o `PATH` da imagem.

### Mudado

- **Dependências atualizadas**: templ 0.3.1100, SQLite (modernc) 1.61.1 e
  yaml 3.0.6. O QR code da 2FA continua aparecendo com o templ novo, que
  passou a filtrar imagens embutidas no HTML.

## [0.5.39] - 2026-10-31

### Mudado

- **2FA opcional por padrão**, como em outros painéis self-hosted: donos e
  admins não são mais obrigados a cadastrar o segundo fator para usar o
  painel, e um painel novo começa com a 2FA opcional (o primeiro acesso
  oferece ativá-la, já marcado, mas deixa pular).
- **Exigir de todos, em Equipe → Segurança**: ligada, a opção "Exigir 2FA
  de todos" vale para todos os papéis, dono e admins inclusive. Quem liga
  sem ter 2FA cai na tela de cadastro logo em seguida, sem ficar trancado
  fora. Painéis que já tinham a opção ligada continuam como estavam.
- **Recomendada em Minha conta**: dono ou admin sem 2FA vê uma recomendação
  discreta no cartão de verificação em duas etapas.

## [0.5.38] - 2026-10-30

Correções da auditoria de segurança de 30/10 (24 itens: 1 alto, 5 médios,
14 baixos e 4 informativos).

### Segurança

- **Backup do painel só do dono, por qualquer caminho**: o link de download,
  a restauração de projeto e a restauração simples recusam o backup do
  painel (chave mestra e banco) para quem não é dono.
- **Backups autênticos**: cada arquivo enviado ao bucket leva uma assinatura
  (HMAC) e a restauração só aceita o que o painel confirma; backup forjado,
  trocado ou reapresentado com outro nome é recusado. Um backup antigo ou de
  outro servidor pede a confirmação "Aceitar backups que o painel não
  consegue confirmar".
- **hangar-cofre**: restaura sem rede e com permissões mínimas, e anula os
  comandos que o app tenha deixado na configuração do Postgres.
- **Restauração de projeto**: passa pelas mesmas validações do deploy, tem
  limite de tamanho (`[backup] max_restore_upload_gb`, 100 GB), de arquivos
  no zip e de tamanho declarado, e confere cada entrada de disco antes de
  extrair. Kit com frase-senha não aceita custo de memória absurdo.
- **Certificados sob demanda**: o limite por hora não desliga mais com o log
  cheio, nomes inválidos não enchem o log, e a memória das decisões tem teto.
- **Auditoria assinada**: a corrente passa a ser assinada com uma chave
  derivada da chave mestra, e os blocos arquivados ficam presos a ela.
- **Desligar backup ou WAL pede sudo**; o log de deploy não aceita linhas
  forjadas por mensagem de commit; o token CSRF do upload saiu do endereço.
- **Atualizador** (root) não segue atalhos para fora da pasta dele; a release
  assina num job isolado, só com CI verde na main; o catálogo de templates
  ganhou sequência e validade (sem replay) e a comunidade só pode subir a
  versão da imagem de um template embutido; imagens auxiliares fixadas por
  digest; Dependabot também para Go e Docker, govulncheck semanal.
- **2FA obrigatória para donos e admins**, e para toda a equipe por padrão.
  "Exigir 2FA de todos" virou opção do painel em **Equipe → Segurança**
  (ligada num painel novo; desligar pede sudo e confirmação, e fica na
  auditoria). Ao atualizar, um painel com `require_2fa = false` mantém a 2FA
  opcional para operadores e leitores, mas **donos e admins sem 2FA caem na
  tela de cadastro no próximo acesso** (só ela e "Sair" abrem até cadastrar).
  O primeiro acesso não tem mais "pular" a 2FA.
- **Segredos mascarados para todos, admin incluído**: a aba Variáveis, o
  editor `.env`, os botões de copiar e o segredo dos domínios dinâmicos só
  mostram valores secretos depois de "Revelar" (um valor) ou "Revelar para
  editar" (todos), com sudo e registro na auditoria. Salvar o `.env` com
  `CHAVE=••••` mantém o valor. Abaixo de admin, os comentários do `.env`
  aparecem como `# ••••` e são mantidos ao salvar.
- **Abaixo de admin, nada de referência a segredo**: uma variável não pode
  mais apontar para um valor secreto (`${{db.PASSWORD}}`, nem embutido numa
  URL ou por uma cadeia), nem para um projeto que a pessoa não vê.
- **Logs**: o `HANGAR_DOMAIN_CHECK_SECRET` e as variáveis com nome de segredo
  passam a ser mascarados no log de deploy, e os logs ao vivo mascaram os
  mesmos valores.
- **Projetos conectados**: quem só vê alguns projetos não vê mais os nomes
  dos outros no canvas, em "Projetos conectados", em "Usado por" nem no
  conector.

## [0.5.37] - 2026-10-29

### Mudado

- **Atualizações e vulnerabilidades por serviço**: a tela lista cada
  serviço (e o Caddy do servidor) com as falhas por gravidade e por o que
  fazer, do mais arriscado para o menos, com filtros e busca. Cada serviço
  tem a própria página de detalhe e o próprio "Copiar", que leva só as
  falhas dele; "Copiar tudo" continua no topo. A aba Visão de cada serviço
  mostra um resumo das vulnerabilidades com atalho para o detalhe.

## [0.5.36] - 2026-10-29

### Adicionado

- **Retenção de dados no padrão de mercado**: uma faxina de hora em hora
  apaga, aos poucos e sem travar o banco, o que só acumula. Métricas por
  minuto ficam 48 h (e por hora, 90 dias); domínios recusados, 7 dias;
  deploys, os últimos 100 por serviço com os logs dos últimos 20; alertas,
  90 dias depois da última ocorrência; histórico de backups enquanto o
  arquivo existe no bucket; vulnerabilidades resolvidas, 180 dias. Depois
  disso o SQLite devolve o espaço aos poucos.
- **Auditoria arquivada sem quebrar a corrente**: registros com mais de 400
  dias viram blocos mensais compactados, guardados por 7 anos, e a
  verificação confere blocos e tabela até a origem.
- **Paginação**: histórico de deploys, backups, alertas, entregas e domínios
  ganham "Mais recentes" / "Mais antigos", sem carregar tudo de uma vez.

## [0.5.35] - 2026-10-29

### Corrigido

- O erro de um deploy cujo app morre ao ligar mostra o código de saída real
  (antes podia aparecer "exit code 0" quando o Docker já tinha reiniciado o
  contêiner).

## [0.5.34] - 2026-10-29

### Adicionado

- **Tempo para ligar**: cada serviço define quanto tempo a versão nova pode
  levar para começar a responder (Configurações → Deploy, de 1 a 15 min).
  O padrão subiu de 2 para 5 minutos, para apps que rodam migrações ou
  enviam arquivos ao ligar subirem sem ajuda.

### Mudado

- **Deploy que morre ao ligar falha na hora**, com as últimas linhas do log
  do app no erro; enquanto o app liga, o log do deploy mostra o progresso a
  cada 15 s. A versão anterior continua no ar em qualquer falha.

## [0.5.33] - 2026-10-29

### Mudado

- **Editor do .env com cara de editor de código**: abre em tela grande como
  o terminal, com número de linha, chaves em azul, comentários em verde e as
  conexões do Hangar (`${{serviço.VAR}}`) destacadas na cor do painel,
  enquanto você digita. Linhas longas rolam para o lado sem quebrar; linhas
  sem `=` ficam sublinhadas e contadas no rodapé.

## [0.5.32] - 2026-10-29

### Corrigido

- **Pausa curta no backup de discos**: a cópia é feita com o serviço
  rodando e a pausa cobre só uma segunda passada com o que mudou. Num disco
  de 1 GB a pausa caiu de dezenas de segundos para menos de 0,1 s. Sem espaço
  para a cópia intermediária, volta ao jeito antigo e avisa no log.
- **Backup que não trava**: um arquivo apagado no meio da cópia, ou um
  ajudante que falha cedo, agora vira erro em vez de deixar o backup parado.
- **Serviço pausado pelo backup**: o card volta para "Rodando" sozinho, e o
  painel não acusa mais "parado" durante a cópia.
- **Links diretos**: abrir um serviço pelo endereço abre o painel do
  serviço na aba pedida; "Criar rotina" na página Backups já abre a rotina.
- **Telas mais compactas**: rotina de backup numa linha, uso do disco
  alinhado, caminho e tamanho do disco lado a lado, card Recursos ocupando a
  largura com Salvar à direita, tabela de destinos sem quebrar nem rolar.
- **Imagem do Caddy atualizada**: Go 1.27.3, go-jose 4.1.6, chi 5.4.0,
  x/net 0.62 e os pacotes do Alpine (curl, brotli) com as correções de
  segurança.

## [0.5.31] - 2026-10-29

### Adicionado

- **Backup do projeto inteiro**: em Configurações do projeto, "Baixar
  backup do projeto" gera um arquivo só com todos os serviços (dados,
  usuários e configuração), usando o último backup testado de cada um, sem
  pausar nada. Em "Novo projeto", a aba "A partir de um backup" recria o
  projeto inteiro a partir desse arquivo, nesta VPS ou em outra: serviços,
  dados, ligações entre eles (`${{svc.VAR}}`) e discos. Sempre num projeto
  novo, com os domínios desligados para a cópia não roubar o tráfego do
  original.

## [0.5.30] - 2026-10-28

### Adicionado

- **Backup completo para qualquer banco**: MariaDB, MySQL, MongoDB, Redis e
  Valkey ganham backup como o Postgres: o banco inteiro, com os usuários e
  senhas, testado num banco descartável antes de valer, sem parar o serviço.
  Os templates trazem a "receita" de cada banco; um banco que o Hangar não
  conhece é copiado com o serviço parado por um instante.
- **Nenhum serviço sem backup**: serviço novo com dados ganha rotina diária
  às 03:00 sozinho, e a página Backups lista quem está "sem backup", com
  "Criar rotina".
- **Baixar backup traz tudo**: dados, usuários e a configuração do serviço
  num arquivo só.

### Mudado

- O Hangar escolhe sozinho o jeito de copiar cada serviço; a pergunta
  "Durante a cópia" saiu da rotina.

## [0.5.29] - 2026-10-28

### Adicionado

- **Backup de discos e volumes**: serviços com volume (RustFS, MinIO,
  Uptime Kuma, Meilisearch, pgAdmin, apps de imagem ou Git com disco) ganham
  rotina de backup, "Fazer backup", "Baixar backup" e "Restaurar", como o
  Postgres. A cópia é exata (donos, permissões, links, ACLs, atributos,
  arquivos esparsos), cifrada, travada no destino e conferida arquivo a
  arquivo antes de valer como "testado". No RustFS/MinIO os usuários e
  permissões do S3 vêm junto.
- **Durante a cópia**: pausar o serviço por alguns segundos (padrão), parar e
  religar, ou copiar com ele rodando. Postgres continua com pg_dump e nunca é
  pausado.
- **Restaurar disco**: num serviço novo (clone) ou por cima do mesmo, com
  cópia de segurança antes e volta automática se algo falhar. A recuperação
  de desastre agora devolve os volumes também.

### Corrigido

- O estado "preparando / download pronto" do "Baixar backup" voltou à aba
  Backups (sumira num redesenho e deixava o download cifrado sem link).

## [0.5.28] - 2026-10-28

### Corrigido

- **Backup do Postgres é um clone completo**: cada backup guarda também os
  usuários do banco (com senha, permissões como BYPASSRLS, grupos e
  configurações), cifrados e travados junto do dump. A restauração recria
  os usuários que faltam exatamente como eram, devolve o dono de cada
  objeto e as configurações do próprio banco (dono, permissões de conexão,
  `ALTER DATABASE … SET`). Uma cópia restaurada conecta com as mesmas
  senhas da produção. Usuários que já existem nunca são alterados.
- **"Testado" confere os usuários**: o teste do backup recria os usuários,
  restaura com donos e permissões e confere cada usuário com o original; se
  algo não bater, o backup não sobe.
- **Baixar backup**: vem um .zip com o dump, os usuários e um README com os
  comandos para restaurar fora do Hangar (hangar-cofre ou `psql` +
  `pg_restore`).
- Backups antigos, sem os usuários, continuam restaurando como antes.

## [0.5.27] - 2026-10-28

### Adicionado

- **Copiar as falhas**: na tela de atualizações e vulnerabilidades, "Copiar
  tudo" no topo e "Copiar" em cada seção. O texto vem em Markdown, por
  serviço, com o repositório, cada pacote (versão atual → corrigida, onde foi
  achado, o comando para atualizar) e cada falha com o link do aviso, pronto
  para colar e pedir a correção. Senhas e variáveis nunca entram.

## [0.5.26] - 2026-10-28

### Adicionado

- **Aviso de versão nova sozinho**: o painel procura versões novas em
  segundo plano a cada ~10 minutos (e ao abrir a tela de atualização), sem
  precisar clicar em "Verificar agora". Com versão nova, aparece um "1"
  vermelho em "Atualizar Hangar". A consulta é um pedido mínimo ao GitHub,
  fora do limite da API; nada é instalado sem você.

### Corrigido

- **Restaurar num serviço novo**: um banco que dá permissões a usuários
  próprios (como `lobot_app`) não restaurava num Postgres novo, porque esses
  usuários não vão no pg_dump; o banco novo ficava vazio. Agora os usuários
  que faltam são criados sem senha antes de restaurar, e a tela avisa quais
  são. Vale também para o `hangar-cofre`.
- **Backup "testado" de verdade**: o teste do backup passa a restaurar com
  as permissões, como a restauração de verdade, e pega esse tipo de problema
  na hora.
- **Restauração que falha aparece**: alerta vermelho com o motivo na aba
  Backups e na tela de Backups; o serviço novo de uma restauração que falhou
  é removido (o original nunca é tocado), e o canvas mostra serviços que
  aparecem ou somem.

## [0.5.25] - 2026-10-28

### Adicionado

- **Valor de cada ponto nos gráficos**: ao passar o mouse (ou o dedo) pelos
  gráficos de CPU, memória e rede, da visão geral e da aba Visão do
  serviço, aparece um cartãozinho com a hora daquela barra e o valor dela;
  na barra mais alta, o cartão avisa que ali foi o pico do período. Com o
  gráfico focado, as setas andam de barra em barra.

### Corrigido

- **Backblaze B2 aceito como destino**: o teste do destino recusava toda
  chave do B2 dizendo que ela "consegue apagar", porque no B2 qualquer chave
  que grava pode esconder um arquivo (marcador de exclusão), o que não apaga
  nada da versão travada. O teste agora tenta apagar uma versão de verdade,
  e só isso reprova a chave.
- **Novo serviço → Meus repositórios**: o botão "Nova credencial" saiu
  (credencial se cria na tela de credenciais) e "Atualizar lista" foi para
  o lugar dele.

## [0.5.24] - 2026-10-28

### Corrigido

- **Canvas sem pulo ao abrir**: ao trocar de projeto, atualizar a página ou
  abrir um serviço pelo endereço, os cards apareciam num canto por um
  instante e depois pulavam para o meio da tela. O canvas agora já nasce
  centralizado e no zoom salvo.

## [0.5.23] - 2026-10-28

### Corrigido

- **Baixar backup de volta**: o botão da aba Backups do serviço tinha sumido
  num redesenho; ele volta, e funciona mesmo sem destino de backup
  cadastrado.

## [0.5.22] - 2026-10-28

### Novo

- **Memória e CPU editáveis**: o card Recursos, em Configurações, muda os
  limites de um serviço depois de criado (antes só dava para escolher na
  criação). Vale no próximo deploy.
- **Workers sem porta**: no mesmo card, a porta interna pode mudar ou ir a
  0. Um serviço de repositório sem `EXPOSE` nascia na porta 8000, e o
  deploy de um worker (que não abre porta) esperava até dar erro. Com 0, o
  deploy só confere que o container segue rodando.
- **Atualizar a lista de repositórios**: um botão na aba Meus repositórios
  busca de novo no GitHub, sem esperar o cache, depois de você mudar o
  acesso do token por lá.
- **Aviso de token só com públicos**: quando a credencial não enxerga
  nenhum repositório privado, o painel diz qual permissão falta
  (Contents: Read-only, ou o escopo repo num token clássico).

## [0.5.21] - 2026-10-27

### Segurança

Mais defesas da auditoria de segurança.

- **Desligar a 2FA pede a senha**, como já acontecia ao ligar: um código de
  recuperação vazado não basta mais.
- **O painel nunca fica sem dono**: dois donos rebaixando um ao outro ao
  mesmo tempo podiam deixar o painel sem nenhum.
- **Segredo dos domínios dos clientes protegido**: uma variável com o mesmo
  nome não substitui mais o segredo que o Hangar usa para assinar a
  checagem.
- **Backups mais robustos**: o arquivamento contínuo do PostgreSQL funciona
  com caminhos de disco que tenham espaço ou símbolos, e backups com links
  forjados são recusados.
- **Ajustes de sistema mais seguros**: as tarefas que rodam como root
  (atualização, firewall, permissões) não seguem mais atalhos (symlinks)
  dentro da pasta do Hangar.
- **Outras**: a checagem de versões de imagem só segue redirecionamentos
  HTTPS; logos de templates com animações em links são recusados.

### Interno

- As actions do CI e do release ficam fixadas por commit, e o Dependabot
  propõe as versões novas toda semana.

## [0.5.20] - 2026-10-27

### Novo

- **Backup no modo simples**: basta cadastrar um destino para os backups
  começarem, sem gerar o kit de recuperação antes. O servidor guarda a
  chave e entrega os arquivos já abertos no download. O kit continua
  disponível para quem quer que só você consiga abrir os backups.
- **Conector de variáveis**: um cartão liga uma variável de um serviço à de
  outro (o endereço do banco, a senha do cache…). Cada serviço oferece os
  próprios nomes e endereços, e quem recebe escolhe como chamar.
- **Trocar a imagem inteira de um serviço** pelas configurações, com
  confirmação.
- **Um diálogo para os discos**: adicionar, editar e remover no mesmo lugar.
  Ao excluir um serviço, os discos dele podem ir junto.
- **Deploy automático com um switch**: o painel acompanha o branch e faz o
  deploy quando ele muda, sem precisar configurar webhook.
- **Editar a porta publicada** no mesmo formulário que a abre.

### Mudado

- **Variáveis num cartão só**: o arquivo `.env` é a fonte da verdade, com
  comentários, seções e ordem preservados, e um botão de copiar em cada
  valor.
- **Telas mais simples** de alertas (histórico e configuração em abas),
  backups (rotinas como lista, restaurações com cartão próprio) e equipe
  (a lista de pessoas, com a confirmação de senha no diálogo).
- **Abas Configurações e Deploy enxutas**: manutenção virou um botão no
  topo do deploy, e o repositório é editado direto no cartão dele.
- **Aba Rede mais limpa**: os domínios do serviço viram uma tabela só (link
  automático e domínios fixos), sem os textos longos. As explicações ficam
  no **?** ao lado do título.
- **Domínios dos clientes num modal**: aceitar domínios, o TXT de posse, a
  rota da app, o segredo e o kit do desenvolvedor saíram da aba e ficam no
  botão **Configurar**, ao lado de "Adicionar domínio". Depois de mudar
  algo, o modal reabre com o resultado. O segredo da app aparece direto
  para administradores, com botão de copiar, sem precisar confirmar a senha
  para ver.

### Corrigido

- **TXT de posse aceito na hora**: quando o cliente abria o domínio antes de
  criar o `_hangar.<domínio>`, o servidor guardava o "não existe" e seguia
  recusando por até 30 minutos depois de o registro ser criado. Agora o
  Hangar pergunta direto aos nameservers do domínio e aceita assim que o
  registro existe.

### Segurança

Correções de uma auditoria de segurança do código. Recomendado atualizar.

- **Projetos separados de verdade**: todo serviço com domínio ficava numa
  rede compartilhada, e de lá alcançava qualquer porta de serviços com
  domínio de outros projetos, sem passar pelo Caddy nem pelo vínculo entre
  projetos. Agora cada serviço fica só na rede do seu projeto, e o Caddy
  entra na rede de cada projeto que ele atende. A mudança é automática ao
  atualizar: o Caddy é recriado uma vez, e nenhum site perde a rota.
- **Ativar a 2FA pede a senha**: antes bastava estar logado. Quem achasse
  um navegador aberto podia cadastrar um celular próprio, passar pela
  confirmação de senha com esse código e trancar o dono fora.
- **Backup do painel só para o dono**: no modo simples, um administrador
  conseguia baixar o backup do painel já aberto, com a chave mestra e o
  banco inteiro, e com eles ler os segredos que são só do dono.
- **Trocar a chave mestra cobre os arquivos .env**: o texto do editor de
  .env (com os valores secretos) ficava na chave antiga depois da troca.
  Quem tinha a chave vazada continuava abrindo, e o painel deixava de ler.
- **hangar-cofre não roda imagem desconhecida**: a restauração usava a
  imagem Docker escrita nos metadados do backup, que não são protegidos
  pela criptografia. Agora só a imagem oficial do postgres é usada
  automaticamente; outra precisa de `-image`.
- **Nomes de outros projetos escondidos**: quem só vê alguns projetos não
  vê mais, na página do serviço, o nome do projeto que recebe domínios dos
  clientes.
- **Defesas extras**: alertas por e-mail não conectam mais em endereços
  internos do servidor; os textos da marca não conseguem rodar comandos
  nas páginas de erro; o redirecionamento depois do login recusa
  caracteres de controle; o logo dos templates abre isolado.

## [0.5.19] - 2026-10-26

### Corrigido

- **Textos que cresciam e voltavam ao trocar de tela**: a fonte era baixada
  de novo a cada página, e o texto aparecia por um instante na fonte do
  sistema. Agora ela fica guardada no navegador como o resto do estilo.
- **Botão Atualizar que "não atualizava a página"**: logo depois do clique a
  página às vezes voltava a mostrar o botão e parava de esperar, enquanto a
  atualização seguia por trás. Agora ela espera até a versão nova responder.
  A atualização para esta versão ainda é aplicada pela versão anterior,
  então pode acontecer uma última vez.

### Segurança

- Go 1.27.3: corrige a vulnerabilidade GO-2026-6809 em `crypto/x509`, que o
  painel alcançava. Recomendado atualizar.

### Interno

- O CI volta a passar por inteiro (testes de navegador acompanham as telas
  atuais).

## [0.5.18] - 2026-10-26

### Novo

- **Domínios dos clientes com Cloudflare**: domínio com a nuvem laranja
  agora é aceito (antes caía em "DNS não aponta para cá"). A tela Domínios
  mostra o caminho de cada pedido: direto ou via Cloudflare. O IP real do
  visitante chega à app (o Hangar só confia no `CF-Connecting-IP` vindo do
  Cloudflare).
- **TXT de posse (opcional)**: com o switch ligado no serviço, um domínio
  novo só recebe certificado se `_hangar.<domínio>` tiver o código que a app
  mostra ao cliente. Domínios que já têm certificado continuam renovando.
- **Limite por hora no painel**: o número de domínios novos por hora é
  ajustado na tela Domínios (1 a 1000), com o uso da hora e aviso perto do
  limite.
- **Endereço dos clientes**: a tela Domínios mostra para onde os clientes
  apontam (`entrada.…`) e avisa se ele estiver com a nuvem laranja.
- **Kit do desenvolvedor**: chamada assinada, código do TXT em
  Python/Node/PHP, texto pronto para o cliente e um teste que confere DNS,
  TXT e a resposta da app sem gravar nem emitir nada.

### Corrigido

- O CI voltou a passar no lint (dois avisos do gosec).

## [0.5.17] - 2026-10-26

### Corrigido

- **Apps de Git com usuário sem privilégio não subiam**: o código baixado do
  Git chegava à imagem legível só pelo root, e um app que roda como usuário
  comum (`USER 10001`, o recomendado) não conseguia ler os próprios arquivos.
  Agora o código mantém as permissões normais do Git.
- O coringa do domínio base em escala aparecia como "por subdomínio, sob
  demanda"; agora mostra o certificado único obtido pelo DNS.

## [0.5.16] - 2026-10-26

### Novo

- **Conectar serviços pelo que eles oferecem**: arrastar de um card a outro
  no canvas, ou **Conectar a…** na aba Variáveis, abre uma janela com o que
  o outro serviço oferece e, para cada valor, a variável do seu app que o
  recebe. O nome sugerido é um que o app já usa ou que o `.env.example` dele
  documenta (`PGHOST`, `POSTGRES_PASSWORD`, `DB_NAME`…), e dá para trocar.
  A variável conectada aparece como "de db · DATABASE_URL", com
  **Desconectar**.
- **Serviço feito por imagem ou Git também oferece valores**: marque a
  variável com o ícone de cabo e os outros serviços podem se conectar a ela.
- **Projetos fixados**: passe o mouse num projeto do menu e fixe no topo. É
  de cada pessoa.
- **Painel no celular**: menu lateral num painel que abre pelo ☰, botões
  em largura total e na proporção do texto, nada passando da tela, canvas
  ajustado à tela ao abrir.

### Corrigido

- Conectar a um serviço que não oferece nada salvava uma variável vazia;
  agora o painel avisa e não salva.
- Trocar a senha do banco deixava os apps com a senha antiga sem aviso;
  agora o que ele oferece se atualiza e os apps mostram "alterações para
  aplicar".
- Uma referência em cadeia (app → api → banco) chegava ao app como texto;
  agora é resolvida, e um ciclo vira aviso.
- Apagar um serviço usado por outros avisa quem vai quebrar.
- A bolinha de status dos logs sumia quando o streaming começava.
- A tela de login não mostra mais o aviso sobre recuperar a senha.

## [0.5.15] - 2026-10-20

### Novo

- **Tema vermelho e logo novo**: o painel ganha o vermelho do logo novo, a
  porta de um hangar, no login, na barra de cima, no ícone da aba e no kit
  de recuperação impresso. A cor padrão da Marca e das páginas de erro dos
  sites acompanha; o roxo antigo continua entre as cores para escolher.

### Mudou

- **Projetos sobem no menu**: logo abaixo da Visão geral, antes de Acesso,
  Operação e Sistema.

## [0.5.14] - 2026-10-20

### Novo

- **Níveis de segurança**: em **Minha conta → Nível de segurança** (só o
  dono), você escolhe quando o painel pede a senha de novo depois do login.
  - **Básico**: só no login. Ações perigosas continuam com a confirmação de
    sempre (digitar o nome). Fica logado até 12 h, mesmo parado.
  - **Médio** (padrão): só no que não tem volta ou mostra segredos (apagar
    projeto, serviço ou disco; restaurar ou baixar backup; ver senhas e
    tokens; terminal; equipe). Vale por 30 min; sai depois de 2 h parado.
  - **Avançado**: toda ação sensível pede, por 5 min; sai depois de 30 min
    parado (era o comportamento de antes).

  Mudar o nível sempre pede a senha e vira alerta de segurança.
- **Copiar o nome na confirmação**: ao apagar projeto ou serviço e ao
  sobrescrever numa restauração, o nome aparece com um botão de copiar; é só
  colar no campo.
- **Novo projeto com um campo só**: você digita o nome e o identificador
  (`noticias-portal`) sai dele, com a prévia na hora.

### Corrigido

- **Botões aceitavam vários cliques**: verificar vulnerabilidades, deploy,
  iniciar/parar/reiniciar, backup agora, baixar e restaurar backup e
  atualizar o Hangar agora fazem uma coisa por clique. O botão mostra que
  está trabalhando e libera quando termina; a página se atualiza sozinha só
  no fim.
- **Atualizar Hangar**: não oferece mais "nova versão" a um painel mais novo
  que a última publicada, não fica preso em "Aplicando a atualização…" onde
  nada aplica a atualização e não diz mais "já atualizado" a um segundo
  clique.
- **Avisos atrás do painel lateral**: as notificações ficam sempre na frente,
  nítidas.
- **Card do canvas "se mexendo"**: ao abrir um serviço, o card só fica
  destacado, sem piscar.
- **Vulnerabilidades**: achados antigos ganham a classificação certa logo
  depois de atualizar, e a coluna de ação não quebra mais o texto.
- O ícone da **Equipe** faltava na busca (⌘K).
- As escolhas de uma opção usam o quadradinho com check, como o resto do
  painel.

## [0.5.13] - 2026-10-19

### Novo

- **Atualizações e vulnerabilidades pelo que fazer**: a página separa as
  pendências em "Resolve com deploy", "Trocar a versão", "No seu código" e
  "Aguardando correção". O painel examina a imagem nova no registro antes de
  dizer que um deploy resolve. Cada pacote vira uma linha ("58 falhas"), e há
  botão só onde o painel resolve: **Fazer deploy**, **Trocar para …** e
  **Atualizar Hangar**. Para bibliotecas da sua app, mostra o comando do seu
  gerenciador (`uv`, `poetry`, `npm`, `go get`…).
- **Trocar a imagem de um serviço**: cartão "Imagem" nas configurações (e o
  botão da página de atualizações). Pede a sua senha e, se a versão nova não
  subir, volta sozinho para a anterior.
- **Discos com uso e limite**: cada disco mostra quanto usa; com limite, uma
  barra ("3,2 GB de 20 GB"), aviso aos 80% e aos 95% e o botão **Aumentar**,
  sem parar o serviço. O limite é opcional e real: o disco não passa do
  tamanho e não lota o servidor. Templates de banco e de armazenamento já vêm
  com um tamanho sugerido.
- **Templates mais completos**: o tempo de desligamento (`stop_grace_period`,
  até 2 min), discos só leitura (`:ro`) e um disco compartilhado entre os
  serviços do mesmo template.

### Corrigido

- **Bancos eram derrubados sem aviso ao parar**: PostgreSQL, Redis e
  qualquer app que troca de usuário não recebiam o sinal de desligar e eram
  encerrados na hora. Agora desligam certinho (o PostgreSQL faz o checkpoint,
  o Redis salva os dados).
- O primeiro boot de um serviço lento (apps Java, bancos importando dados)
  podia ser derrubado depois de 2 min mesmo com o template pedindo mais; o
  Hangar agora espera o que o healthcheck declara (até 15 min).
- Dois painéis no mesmo Docker podiam mexer nos containers um do outro. Cada
  painel agora só toca no que criou; o que já roda é reconhecido na
  atualização.
- "Último acesso" na Equipe dizia "nunca entrou" para quem já tinha saído;
  agora fica guardado na conta.
- O uso de disco por serviço (aba Métricas) aparecia vazio em versões novas do
  Docker.
- **Depois de reiniciar o servidor, o proxy de borda podia não voltar**: outro
  container pegava o endereço fixo dele durante o boot e todos os sites
  ficavam fora. O painel agora libera o endereço antes de subir a borda.
- O instalador passa a instalar o `e2fsprogs` quando falta (usado pelo limite
  de disco).

## [0.5.12] - 2026-10-18

### Novo

- **Catálogo de templates que se atualiza sozinho**: o painel passa a baixar
  uma vez por dia o catálogo assinado de
  [hangar-templates](https://github.com/JuniorCarlini/hangar-templates). Um
  robô sobe cada template para a imagem estável mais nova que a regra dele
  permite (bancos de dados não pulam de versão major), confere tudo com as
  regras do painel e assina. Templates novos chegam sem precisar de versão
  nova do Hangar.
- **Filezam no catálogo**: gestor de arquivos na web, o primeiro template de
  terceiros.

### Melhorado

- **Proxy de borda atualizado**: Caddy 2.11.7 com as correções mais novas;
  a verificação de vulnerabilidades da borda vai de 6 avisos para nenhum.
  Nesta atualização a borda é recriada uma vez (alguns segundos fora do ar).
- Dependências atualizadas (bibliotecas Go, ferramentas de verificação) e
  RustFS 1.0.3 no template.

## [0.5.11] - 2026-10-18

### Melhorado

- **Vulnerabilidades em todas as linguagens**: o painel passa a analisar a
  imagem de cada serviço com o OSV-SCALIBR (do Google, a mesma equipe do
  OSV.dev). Além de Python, npm e PHP, agora entram Go (inclusive direto do
  binário), Java/Kotlin, Rust, Ruby, .NET, yarn, pnpm, bun, Dart, Elixir e
  outras, e os pacotes de Red Hat, Rocky, Arch e mais sistemas.
- **A borda (Caddy) também é verificada**: as bibliotecas Go do proxy que
  protege todos os sites passam a gerar aviso quando tiverem falha.
- A análise lê a imagem, não o container em execução; continua saindo do
  servidor só o nome e a versão de cada pacote. Imagens acima de 3 GB, ou sem
  espaço em disco suficiente, usam o método anterior.

## [0.5.10] - 2026-10-18

### Melhorado

- **O painel não depende mais de SSH para se recuperar**:
  - As permissões da configuração, da chave mestra e da pasta de dados são
    conferidas e corrigidas a cada início do painel.
  - Se o Docker ou o proxy de borda (Caddy) não subirem no boot, o painel
    tenta de novo sozinho e confere o Caddy a cada minuto.
  - O Caddy só guarda como configuração de boot uma que ele aceitou; se a
    completa for recusada, ele sobe com a última boa ou com uma mínima que
    serve o painel.
  - O certificado do próprio painel nunca depende do token do DNS.
  - As regras de firewall do painel são reaplicadas a cada 3 minutos.
  - A porta 7702 do painel fica reservada.
- **Atualização mais segura**: antes de parar o painel, ela confere se a
  versão nova consegue ler a configuração e se há espaço em disco; se não,
  nem começa. Na volta automática, espera a versão anterior subir de verdade.
  Cópias antigas do banco são apagadas (ficam as 3 mais novas).
- **Bloqueio por senha errada é temporário**: 15 minutos, dobrando até 24 h.
  Quem digita a senha certa vê até quando a conta está bloqueada, e as
  sessões já abertas continuam valendo.
- **Modal "Adicionar domínio" mais simples**: "Normal", "Coringa limitado"
  (até 50 novos por semana, sem token) e "Coringa ilimitado" (com o token do
  DNS), cada um explicado em uma frase.

### Corrigido

- O modo "Coringa ilimitado" é recusado com uma mensagem clara se o proxy de
  borda não tiver o módulo de DNS, e desfaz o que salvou se o domínio não
  puder ser adicionado.

## [0.5.9] - 2026-10-18

### Novo

- **Como o domínio funciona, escolhido na hora de adicionar**: o modal
  **Adicionar domínio** tem três modos, cada um explicado em linguagem simples:
  - **Normal**: um endereço só, como hoje.
  - **Coringa**: `*.seudominio`, cada subdomínio ganha o próprio certificado
    na primeira visita. Não precisa de token.
  - **Em escala**: um certificado coringa único cobre todos os subdomínios,
    obtido pelo DNS com o token do provedor (Cloudflare). Antes isso exigia
    editar o `hangar.toml` pelo SSH; agora é tudo pelo painel.
- **Token do DNS protegido**: o painel testa o token na Cloudflare antes de
  salvar e recusa se ele não enxergar a zona do domínio (por isso "Em escala"
  só vale para um domínio cujo DNS é seu; para o domínio de um cliente, use
  Normal ou Coringa). O token fica cifrado, nunca é mostrado de volta e só
  um admin, confirmando a senha, troca. Trocar o domínio base pede
  confirmação, porque os links automáticos mudam junto.

### Melhorado

- **Caddy com o módulo de DNS já embutido**: a borda passa a usar a imagem
  `hangar-caddy`, publicada a cada versão e fixada no binário assinado. Ela só
  muda quando o próprio Caddy muda, então atualizar o Hangar não reinicia a
  borda à toa. Na primeira atualização para esta versão a borda é recriada
  uma vez (alguns segundos).

## [0.5.8] - 2026-10-18

### Corrigido

- **Confirmar senha (sudo)**: senha errada numa conta sem 2FA agora diz
  "Senha incorreta" (antes aparecia a mensagem do código de 2FA), o erro
  volta para o próprio formulário em vez de uma página de texto, e páginas
  abertas em outras abas continuam funcionando depois da confirmação (antes
  davam "Requisição recusada").
- **Certificado coringa do domínio base**: um domínio `*.seudominio` cadastrado
  à mão não passa mais na frente do certificado coringa (DNS-01) do domínio
  base, o que fazia cada subdomínio pedir um certificado próprio e gastar o
  limite do Let's Encrypt. Endereços de webhook no domínio base também não
  pedem mais um certificado repetido.

## [0.5.7] - 2026-10-18

### Melhorado

- **Atualizações e vulnerabilidades com páginas**: a lista de pendências
  mostra 25 itens por vez, com paginação no rodapé. Os cartões do topo
  continuam contando tudo.

### Corrigido

- **Falsos "críticos" em imagens Debian e Alpine**: o painel oferecia a uma
  imagem Debian 13 a correção que só existe no Debian 14 (e ao Alpine 3.23 a
  do 3.24). Agora a correção sugerida é a da versão do sistema que roda no
  container; quando ela ainda não existe, o aviso aparece como "Segurança",
  sem correção, em vez de "Crítico". Clique em **Verificar agora** depois de
  atualizar para refazer a lista.
- **Prévia do compose escondida**: ao clicar em **Analisar**, a janela agora
  rola até a prévia, que ficava abaixo do botão e parecia não ter aparecido.
- **Convite repetido para o mesmo e-mail**: um convite novo substitui o que
  estava aberto para o mesmo endereço, e criar a conta encerra os outros
  links dela. Convites antigos que sobraram podem ser cancelados em
  **Equipe**.

## [0.5.6] - 2026-10-18

### Corrigido

- **Redis reiniciando sem parar**: a imagem `redis:8` passou a trocar de
  usuário com `setpriv`, que precisa de uma permissão a mais (`SETPCAP`). Os
  templates Redis (cache e filas) agora dão essa permissão, e os Redis já
  criados são corrigidos na atualização: basta clicar em **Deploy** no
  serviço. O Redis continua rodando como usuário comum e sem nenhuma
  permissão especial depois de iniciar.

## [0.5.5] - 2026-10-18

### Melhorado

- **Painel mais rápido pela internet**: as páginas do painel agora vão
  comprimidas (a do canvas cai de ~165 KB para ~20 KB), e abrir um serviço
  no canvas baixa só o painel lateral dele (12 KB em vez de 174 KB). O
  cartão clicado pisca enquanto o painel chega.

### Corrigido

- No **Terminal**, o botão Reconectar ficou da mesma altura do seletor
  bash/sh, e o botão dos comandos se chama "Novo comando".

## [0.5.4] - 2026-10-18

### Corrigido

- Logo depois de ligar o **Público**, abrir o link mostrava um erro do
  navegador enquanto o certificado ainda não tinha saído. Agora o botão
  de abrir leva à página "Ativando a conexão segura", que entra sozinha no
  site quando o certificado fica pronto, e o selo muda para "HTTPS ativo"
  sem precisar recarregar.

## [0.5.3] - 2026-10-18

### Corrigido

- O **histórico de atualizações** ficava vazio: o resultado de cada
  atualização não chegava a ser registrado. Agora é registrado, e o
  histórico mostra também as atualizações feitas antes desta correção.
- O ícone de **Equipe** na barra lateral ganhou animação, como os outros.

## [0.5.2] - 2026-10-18

### Alterado

- O **código de confirmação do kit** agora tem máscara: os traços entram
  sozinhos (XXXX-XXXX-XXXX) e não passa de 12 caracteres.

## [0.5.1] - 2026-10-18

### Corrigido

- Em **Equipe**, sem nenhum projeto criado, a escolha de projetos mostra o
  aviso no mesmo estilo das outras telas vazias.

## [0.5.0] - 2026-10-18

### Adicionado

- **Equipe** (só para o dono): convide pessoas por um link de uso único
  (24 h), escolha o papel (Admin, Operador ou Leitor) e, para Operador e
  Leitor, quais projetos a pessoa vê. Quem fica limitado a alguns projetos
  vê só esses projetos e a própria conta: os outros projetos e as telas
  do servidor somem da barra lateral, da busca e da visão geral, e não
  abrem nem pelo endereço. Mudar o acesso ou remover alguém encerra as
  sessões da pessoa na hora; o último dono não pode ser removido.

### Corrigido

- Depois de clicar em **Atualizar**, a tela travava (às vezes na página de
  "fora do ar"). Agora ela espera o painel reiniciar e se recarrega
  sozinha quando a versão nova está no ar.

## [0.4.5] - 2026-10-18

### Alterado

- Para confirmar o Kit de recuperação e para restaurar um backup, o
  arquivo do kit agora é escolhido numa área de arrastar e soltar (ou
  clicar), com o nome do arquivo escolhido embaixo. Na confirmação, o
  código se preenche sozinho logo abaixo.

## [0.4.4] - 2026-10-18

### Corrigido

- O **histórico de atualizações** mostrava só a última; agora lista todas
  as atualizações feitas pelo painel, da mais nova para a mais antiga.

## [0.4.3] - 2026-10-18

### Corrigido

- A **versão em papel do Kit de recuperação** saía deslocada, estreita, sem
  o logo e com uma segunda página em branco. Agora ocupa uma página A4
  inteira, com o QR code ao lado das chaves e o aviso com um ícone.

### Alterado

- O arquivo **hangar-kit.txt** ficou mais claro, na mesma ordem do papel:
  os dados da chave, o que ela é, como usar, o aviso e, por último, a
  chave secreta.

## [0.4.2] - 2026-10-18

### Alterado

- A **versão em papel do Kit de recuperação** ganhou um layout de verdade:
  cabeçalho, nome, data e código de confirmação, o QR code ao lado da chave
  secreta (em grupos de quatro, fácil de ler), três passos de como usar e
  um aviso para não fotografar nem enviar por mensagem.

## [0.4.1] - 2026-10-18

### Corrigido

- No rodapé da barra lateral, a versão aparece sozinha e centralizada; um
  clique abre a tela de atualização.

## [0.4.0] - 2026-10-17

### Adicionado

- **Lembrete do Kit de recuperação**: a cada 5 meses o painel pergunta se o
  kit ainda está guardado (uma faixa no topo, só para o dono). Basta
  escolher o arquivo do kit ou digitar o código de confirmação de novo.
- Em **Backups**, um quadro **O que é salvo e quando**: o painel todo dia e
  depois de mudanças, os PostgreSQL no intervalo que você escolher, e por
  quanto tempo cada cópia fica guardada. MariaDB, MongoDB, Redis e os
  arquivos dos apps ainda não têm backup automático, e o quadro diz isso.

### Alterado

- As notas de cada versão, na tela de atualização, agora são o texto do
  CHANGELOG, em português e sem marcação.
- O instalador não pede mais para copiar a chave mestra pelo SSH: o Kit de
  recuperação, gerado no painel, já cobre o backup do painel com a chave.
- Os passos para ligar os backups foram reescritos em palavras simples,
  inclusive por que o bucket é criado por você, e não pelo Hangar.
- O rodapé da barra lateral mostra só o IP do servidor e a versão do
  Hangar, com o aviso de versão nova. CPU e memória ficam na Visão geral.

## [0.3.3] - 2026-10-17

### Adicionado

- A **Visão geral** e as métricas de cada serviço se atualizam sozinhas a
  cada 10 segundos, sem recarregar a página.

### Corrigido

- Em **Minha conta**, os botões de tema agora ocupam a largura toda, como
  em Marca.

## [0.3.2] - 2026-10-17

### Corrigido

- Em **Minha conta → Preferências**, o seletor de tema ficava desalinhado
  dos campos de nome e idioma.

## [0.3.1] - 2026-10-17

### Corrigido

- Um endereço que não existe no painel mostrava "404 page not found" em
  texto puro; agora aparece a página de erro do próprio Hangar, com um
  botão para voltar ao início. O mesmo vale para acesso negado e excesso
  de tentativas.

## [0.3.0] - 2026-10-17

### Adicionado

- **Painel na internet com HTTPS, sem SSH**: a instalação já liga o HTTPS e
  mostra o endereço do painel, `https://hangar.<seu-ip>.sslip.io`, com
  certificado de verdade e sem precisar de domínio. Com domínio:
  `[panel] public_host`. Se as portas 80/443 estiverem ocupadas, o painel
  fica pelo túnel SSH, como antes.

### Alterado

- O primeiro acesso não pede mais código: a tela de criar a conta de dono
  fica aberta por **30 minutos** depois que o Hangar liga. Passou do prazo,
  `sudo systemctl restart hangard` abre mais 30.

## [0.2.0] - 2026-10-17

### Adicionado

- **Primeiro acesso pelo navegador**: na primeira visita ao painel aparece
  **Criar a conta de dono** (e-mail, senha e verificação em duas etapas
  opcional, que já vem marcada). Para ninguém mais criar a conta antes de
  você, a tela pede o **código de configuração** que o instalador mostra no
  fim; ela some assim que o dono existe. `hangard user create` continua
  funcionando.

### Alterado

- A verificação em duas etapas passa a ser opcional por padrão em novas
  instalações (`require_2fa = false`): cada conta liga em **Minha conta**, e
  quem está sem ela vê um aviso no topo. Instalações existentes não mudam.

## [0.1.0] - 2026-10-17

Primeira versão pública.

### Adicionado

- **Projetos e serviços**: cada projeto tem a própria rede Docker. Um serviço
  nasce de uma imagem, de um repositório Git, de um template de um clique ou
  de um `docker-compose.yaml` colado. Serviços se ligam por referência
  (`${{db.DATABASE_URL}}`).
- **Templates**: PostgreSQL, MariaDB, MongoDB, Redis e Valkey (cache ou
  filas), RabbitMQ, Meilisearch, RustFS (S3), n8n, Uptime Kuma, pgAdmin e
  Adminer, já endurecidos. Os de administração nascem internos.
- **HTTPS automático**: cada porta pública ganha um link
  `projeto-servico.IP.sslip.io` com certificado de verdade, ou um subdomínio
  do seu domínio (curinga via DNS-01). Domínios próprios, e domínios dos
  clientes com HTTPS sob demanda autorizado pela app.
- **Deploy** sem downtime, rollback em segundos, build por Git com BuildKit,
  webhook do GitHub e comando pré-deploy.
- **Backups** cifrados com age, enviados para S3 com Object Lock, com WAL
  contínuo e kit de recuperação.
- **Segurança**: 2FA obrigatória, modo sudo para ações críticas, papéis,
  auditoria encadeada, alertas de segurança e botão **Trancar painel**. Nada
  vai para a internet sem senha confirmada.
- **Operação**: métricas e logs ao vivo, terminal no navegador, alertas por
  Telegram, e-mail e webhook, links públicos de status e monitor de
  vulnerabilidades.
- **Instalação de um comando** e **atualização com um clique**, com release
  assinada (Ed25519) e volta automática se a versão nova não subir.
- Português e inglês, tema claro, escuro ou do sistema.

[Não lançado]: https://github.com/JuniorCarlini/hangar/compare/v0.5.42...HEAD
[0.5.42]: https://github.com/JuniorCarlini/hangar/compare/v0.5.41...v0.5.42
[0.5.41]: https://github.com/JuniorCarlini/hangar/compare/v0.5.40...v0.5.41
[0.5.40]: https://github.com/JuniorCarlini/hangar/compare/v0.5.39...v0.5.40
[0.5.39]: https://github.com/JuniorCarlini/hangar/compare/v0.5.38...v0.5.39
[0.5.38]: https://github.com/JuniorCarlini/hangar/compare/v0.5.37...v0.5.38
[0.5.37]: https://github.com/JuniorCarlini/hangar/compare/v0.5.36...v0.5.37
[0.5.36]: https://github.com/JuniorCarlini/hangar/compare/v0.5.35...v0.5.36
[0.5.35]: https://github.com/JuniorCarlini/hangar/compare/v0.5.34...v0.5.35
[0.5.34]: https://github.com/JuniorCarlini/hangar/compare/v0.5.33...v0.5.34
[0.5.33]: https://github.com/JuniorCarlini/hangar/compare/v0.5.32...v0.5.33
[0.5.32]: https://github.com/JuniorCarlini/hangar/compare/v0.5.31...v0.5.32
[0.5.31]: https://github.com/JuniorCarlini/hangar/compare/v0.5.30...v0.5.31
[0.5.30]: https://github.com/JuniorCarlini/hangar/compare/v0.5.29...v0.5.30
[0.5.29]: https://github.com/JuniorCarlini/hangar/compare/v0.5.28...v0.5.29
[0.5.28]: https://github.com/JuniorCarlini/hangar/compare/v0.5.27...v0.5.28
[0.5.27]: https://github.com/JuniorCarlini/hangar/compare/v0.5.26...v0.5.27
[0.5.26]: https://github.com/JuniorCarlini/hangar/compare/v0.5.25...v0.5.26
[0.5.25]: https://github.com/JuniorCarlini/hangar/compare/v0.5.24...v0.5.25
[0.5.24]: https://github.com/JuniorCarlini/hangar/compare/v0.5.23...v0.5.24
[0.5.23]: https://github.com/JuniorCarlini/hangar/compare/v0.5.22...v0.5.23
[0.5.22]: https://github.com/JuniorCarlini/hangar/compare/v0.5.21...v0.5.22
[0.5.21]: https://github.com/JuniorCarlini/hangar/compare/v0.5.20...v0.5.21
[0.5.20]: https://github.com/JuniorCarlini/hangar/compare/v0.5.19...v0.5.20
[0.5.19]: https://github.com/JuniorCarlini/hangar/compare/v0.5.18...v0.5.19
[0.5.18]: https://github.com/JuniorCarlini/hangar/compare/v0.5.17...v0.5.18
[0.5.17]: https://github.com/JuniorCarlini/hangar/compare/v0.5.16...v0.5.17
[0.5.16]: https://github.com/JuniorCarlini/hangar/compare/v0.5.15...v0.5.16
[0.5.15]: https://github.com/JuniorCarlini/hangar/compare/v0.5.14...v0.5.15
[0.5.14]: https://github.com/JuniorCarlini/hangar/compare/v0.5.13...v0.5.14
[0.5.13]: https://github.com/JuniorCarlini/hangar/compare/v0.5.12...v0.5.13
[0.5.12]: https://github.com/JuniorCarlini/hangar/compare/v0.5.11...v0.5.12
[0.5.11]: https://github.com/JuniorCarlini/hangar/compare/v0.5.10...v0.5.11
[0.5.10]: https://github.com/JuniorCarlini/hangar/compare/v0.5.9...v0.5.10
[0.5.9]: https://github.com/JuniorCarlini/hangar/compare/v0.5.8...v0.5.9
[0.5.8]: https://github.com/JuniorCarlini/hangar/compare/v0.5.7...v0.5.8
[0.5.7]: https://github.com/JuniorCarlini/hangar/compare/v0.5.6...v0.5.7
[0.5.6]: https://github.com/JuniorCarlini/hangar/compare/v0.5.5...v0.5.6
[0.5.5]: https://github.com/JuniorCarlini/hangar/compare/v0.5.4...v0.5.5
[0.5.4]: https://github.com/JuniorCarlini/hangar/compare/v0.5.3...v0.5.4
[0.5.3]: https://github.com/JuniorCarlini/hangar/compare/v0.5.2...v0.5.3
[0.5.2]: https://github.com/JuniorCarlini/hangar/compare/v0.5.1...v0.5.2
[0.5.1]: https://github.com/JuniorCarlini/hangar/compare/v0.5.0...v0.5.1
[0.5.0]: https://github.com/JuniorCarlini/hangar/compare/v0.4.5...v0.5.0
[0.4.5]: https://github.com/JuniorCarlini/hangar/compare/v0.4.4...v0.4.5
[0.4.4]: https://github.com/JuniorCarlini/hangar/compare/v0.4.3...v0.4.4
[0.4.3]: https://github.com/JuniorCarlini/hangar/compare/v0.4.2...v0.4.3
[0.4.2]: https://github.com/JuniorCarlini/hangar/compare/v0.4.1...v0.4.2
[0.4.1]: https://github.com/JuniorCarlini/hangar/compare/v0.4.0...v0.4.1
[0.4.0]: https://github.com/JuniorCarlini/hangar/compare/v0.3.3...v0.4.0
[0.3.3]: https://github.com/JuniorCarlini/hangar/compare/v0.3.2...v0.3.3
[0.3.2]: https://github.com/JuniorCarlini/hangar/compare/v0.3.1...v0.3.2
[0.3.1]: https://github.com/JuniorCarlini/hangar/compare/v0.3.0...v0.3.1
[0.3.0]: https://github.com/JuniorCarlini/hangar/compare/v0.2.0...v0.3.0
[0.2.0]: https://github.com/JuniorCarlini/hangar/compare/v0.1.0...v0.2.0
[0.1.0]: https://github.com/JuniorCarlini/hangar/releases/tag/v0.1.0
