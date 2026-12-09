<?php
// Mail.php — 邮件发信适配（收编 focapi email_auth_mail.php 的 PHPMailer 调用形态，
// smtp.feishu.cn noreply@feiyang.ac.cn，生产验证过的通道）。

declare(strict_types=1);

require_once __DIR__ . '/phpmailer/Exception.php';
require_once __DIR__ . '/phpmailer/PHPMailer.php';
require_once __DIR__ . '/phpmailer/SMTP.php';

final class Mail {

    /** 发送验证码邮件。返回 true/false；失败细节进 error_log（不含收件人地址全文、不含验证码） */
    public static function deliver(string $target, string $code, string $purpose): bool {
        $label = $purpose === 'bind' ? '邮箱绑定' : '邮箱登录';
        try {
            $smtp = fy_config()['email'];
            $mail = new \PHPMailer\PHPMailer\PHPMailer(true);
            $mail->isSMTP();
            $mail->SMTPDebug = 0;
            $mail->SMTPAuth = true;
            $mail->Host = (string)$smtp['smtp_host'];
            $mail->Username = (string)$smtp['username'];
            $mail->Password = (string)$smtp['password'];
            $mail->Port = (int)$smtp['smtp_port'];
            $mail->SMTPSecure = \PHPMailer\PHPMailer\PHPMailer::ENCRYPTION_SMTPS;
            $mail->Timeout = 5;
            $mail->getSMTPInstance()->Timelimit = 5;
            $mail->CharSet = 'UTF-8';
            $mail->setFrom((string)$smtp['username'], '飞扬俱乐部');
            $mail->addAddress($target);
            $mail->isHTML(true);
            $mail->Subject = '飞扬' . $label . '验证码';
            $mail->Body = '您的飞扬' . $label . '验证码为 <strong>' . htmlspecialchars($code, ENT_QUOTES, 'UTF-8')
                . '</strong>，10分钟内有效。请勿向他人提供验证码。如非本人操作，请忽略此邮件。';
            return $mail->send() === true;
        } catch (Throwable $e) {
            error_log('[Mail] deliver failed: ' . get_class($e) . ' reason=' . $e->getMessage());
            return false;
        }
    }
}
