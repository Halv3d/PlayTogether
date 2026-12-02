<?php
declare(strict_types=1);
session_start();

function clean(string $value): string {
    return htmlspecialchars(trim($value), ENT_QUOTES, 'UTF-8');
}

function redirect(string $view): never {
    header('Location: ?view=' . urlencode($view));
    exit;
}

function validTime(string $value): bool {
    $time = DateTime::createFromFormat('!H:i', $value);
    return $time !== false && $time->format('H:i') === $value;
}

$servername="Halve\SQLEXPRESS01";
$connectionOptions=[
    "Database"=>"DLSU",
    "Uid"=>"",
    "PWD"=>""
];

$databaseError = '';
$connect = sqlsrv_connect($servername, $connectionOptions);
if ($connect === false) {
    $databaseError = 'SQL Server connection failed: ' . print_r(sqlsrv_errors(), true);
}

$message = '';
$error = $databaseError;
if (!empty($_SESSION['account_notice'])) {
    $error = (string)$_SESSION['account_notice'];
    unset($_SESSION['account_notice']);
}

if ($connect !== false && isset($_SESSION['user'])) {
    $sql = 'SELECT is_banned, name, email, preferred_sport, skill_level, avatar
            FROM users WHERE id = ?';
    $params = [(int)$_SESSION['user']['id']];
    $sessionQuery = sqlsrv_query($connect, $sql, $params);
    if ($sessionQuery === false) {
        die(print_r(sqlsrv_errors(), true));
    }
    $sessionAccount = sqlsrv_fetch_array($sessionQuery, SQLSRV_FETCH_ASSOC);
    if ($sessionAccount === false) {
        die(print_r(sqlsrv_errors(), true));
    }
    if ($sessionAccount === null || (bool)$sessionAccount['is_banned']) {
        unset($_SESSION['user']);
        $error = 'Your account is unavailable. Contact an administrator if you believe this is an error.';
        if (in_array($_GET['view'] ?? 'home', ['dashboard', 'manager', 'admin'], true)) {
            $_SESSION['account_notice'] = $error;
        }
    } else {
        $_SESSION['user']['name'] = $sessionAccount['name'];
        $_SESSION['user']['email'] = $sessionAccount['email'];
        $_SESSION['user']['preferred_sport'] = $sessionAccount['preferred_sport'];
        $_SESSION['user']['skill_level'] = $sessionAccount['skill_level'];
        $_SESSION['user']['avatar'] = $sessionAccount['avatar'];
    }
}

if ($_SERVER['REQUEST_METHOD'] === 'POST' && $connect !== false) {
    $action = $_POST['action'] ?? '';

    if ($action === 'register') {
        $name = clean($_POST['name'] ?? '');
        $email = strtolower(clean($_POST['email'] ?? ''));
        $password = (string)($_POST['password'] ?? '');
        $roleName = ($_POST['role'] ?? 'Player') === 'Venue Manager' ? 'Venue Manager' : 'Player';

        if ($name === '' || !filter_var($email, FILTER_VALIDATE_EMAIL) || strlen($password) < 6) {
            $error = 'Enter a valid name, email, and password with at least 6 characters.';
        } else {
            $sqlRole = 'SELECT id FROM roles WHERE name = ?';
            $paramsRole = [$roleName];
            $resultRole = sqlsrv_query($connect, $sqlRole, $paramsRole);
            if ($resultRole === false) {
                $error = print_r(sqlsrv_errors(), true);
            } else {
                $roleRow = sqlsrv_fetch_array($resultRole, SQLSRV_FETCH_ASSOC);
                $sqlInsert = 'INSERT INTO users (role_id, name, email, password_hash, preferred_sport, skill_level)
                              VALUES (?, ?, ?, ?, ?, ?)';
                $paramsInsert = [
                    $roleRow['id'],
                    $name,
                    $email,
                    password_hash($password, PASSWORD_DEFAULT),
                    clean($_POST['sport'] ?? 'Pickleball'),
                    clean($_POST['skill'] ?? 'Beginner'),
                ];
                $resultInsert = sqlsrv_query($connect, $sqlInsert, $paramsInsert);
                if ($resultInsert === false) {
                    $error = print_r(sqlsrv_errors(), true);
                } else {
                    $message = 'Registration successful. Please log in.';
                }
            }
        }
    }

    if ($action === 'login') {
        $email = strtolower(clean($_POST['email'] ?? ''));
        $password = (string)($_POST['password'] ?? '');
        $sql = 'SELECT u.*, r.name AS role
                FROM users u
                JOIN roles r ON r.id = u.role_id
                WHERE u.email = ?';
        $params = [$email];
        $query = sqlsrv_query($connect, $sql, $params);
        if ($query === false) {
            die(print_r(sqlsrv_errors(), true));
        }
        $row = sqlsrv_fetch_array($query, SQLSRV_FETCH_ASSOC);

        if ($row && !(bool)$row['is_banned'] && password_verify($password, $row['password_hash'])) {
            $_SESSION['user'] = [
                'id' => (int)$row['id'],
                'role' => $row['role'],
                'name' => $row['name'],
                'email' => $row['email'],
                'preferred_sport' => $row['preferred_sport'],
                'skill_level' => $row['skill_level'],
                'avatar' => $row['avatar'],
            ];
            $message = 'Welcome back, ' . $row['name'] . '!';
        } else {
            $error = 'Incorrect email or password.';
        }
    }

    if ($action === 'logout') {
        unset($_SESSION['user']);
        $message = 'You have been logged out.';
    }

    if (isset($_SESSION['user'])) {
        $userId = (int)$_SESSION['user']['id'];

        if ($_SESSION['user']['role'] === 'Admin' && in_array($action, ['ban_user', 'unban_user'], true)) {
            $targetId = filter_var($_POST['user_id'] ?? null, FILTER_VALIDATE_INT);
            if ($targetId === false || $targetId === null || $targetId < 1 || $targetId === $userId) {
                $error = 'Choose a valid user to update. You cannot ban your own account.';
            } else {
                $sql = 'SELECT r.name AS role FROM users u JOIN roles r ON r.id = u.role_id WHERE u.id = ?';
                $params = [$targetId];
                $targetQuery = sqlsrv_query($connect, $sql, $params);
                if ($targetQuery === false) {
                    die(print_r(sqlsrv_errors(), true));
                }
                $target = sqlsrv_fetch_array($targetQuery, SQLSRV_FETCH_ASSOC);
                if ($target === false) {
                    die(print_r(sqlsrv_errors(), true));
                }
                if ($target === null) {
                    $error = 'The selected account could not be found.';
                } elseif ($target['role'] === 'Admin') {
                    $error = 'Admin accounts cannot be banned or unbanned.';
                } else {
                    $banned = $action === 'ban_user' ? 1 : 0;
                    $sql = 'UPDATE users SET is_banned = ? WHERE id = ?';
                    $params = [$banned, $targetId];
                    $result = sqlsrv_query($connect, $sql, $params);
                    if ($result === false) {
                        die(print_r(sqlsrv_errors(), true));
                    }
                    $message = $banned ? 'The account has been banned.' : 'The account has been unbanned.';
                }
            }
        }

        if ($action === 'update_profile') {
            $name = clean($_POST['name'] ?? '');
            $preferredSport = clean($_POST['preferred_sport'] ?? '');
            $skillLevel = clean($_POST['skill_level'] ?? '');
            $avatarPath = null;
            $upload = $_FILES['avatar'] ?? null;

            if ($name === '' || $preferredSport === '' || !in_array($skillLevel, ['Beginner', 'Intermediate', 'Advanced'], true)) {
                $error = 'Enter your name, preferred sport, and a valid skill level.';
            } else {
                $sql = 'SELECT TOP (1) id FROM sports WHERE name = ?';
                $params = [$preferredSport];
                $sportQuery = sqlsrv_query($connect, $sql, $params);
                if ($sportQuery === false) {
                    die(print_r(sqlsrv_errors(), true));
                }
                $sportRow = sqlsrv_fetch_array($sportQuery, SQLSRV_FETCH_ASSOC);
                if ($sportRow === false) {
                    die(print_r(sqlsrv_errors(), true));
                }
                if ($sportRow === null) {
                    $error = 'Choose a sport from the available list.';
                }
            }

            if ($error === '' && $upload && $upload['error'] !== UPLOAD_ERR_NO_FILE) {
                if ($upload['error'] !== UPLOAD_ERR_OK || $upload['size'] > 5 * 1024 * 1024) {
                    $error = 'Choose an image smaller than 5 MB.';
                } else {
                    $imageInfo = getimagesize($upload['tmp_name']);
                    $imageTypes = [
                        'image/jpeg' => 'jpg',
                        'image/png' => 'png',
                        'image/webp' => 'webp',
                        'image/gif' => 'gif',
                    ];
                    $mimeType = is_array($imageInfo) ? ($imageInfo['mime'] ?? '') : '';
                    if ($imageInfo === false || !isset($imageTypes[$mimeType])) {
                        $error = 'Upload a JPEG, PNG, WebP, or GIF profile image.';
                    } else {
                        $uploadDirectory = __DIR__ . DIRECTORY_SEPARATOR . 'uploads';
                        if (!is_dir($uploadDirectory) && !mkdir($uploadDirectory, 0755, true) && !is_dir($uploadDirectory)) {
                            $error = 'The profile image folder could not be created.';
                        } else {
                            $fileName = bin2hex(random_bytes(16)) . '.' . $imageTypes[$mimeType];
                            $destination = $uploadDirectory . DIRECTORY_SEPARATOR . $fileName;
                            if (!move_uploaded_file($upload['tmp_name'], $destination)) {
                                $error = 'The profile image could not be saved.';
                            } else {
                                $avatarPath = 'uploads/' . $fileName;
                            }
                        }
                    }
                }
            }

            if ($error === '') {
                if ($avatarPath === null) {
                    $sql = 'UPDATE users SET name = ?, preferred_sport = ?, skill_level = ? WHERE id = ?';
                    $params = [$name, $preferredSport, $skillLevel, $userId];
                } else {
                    $sql = 'UPDATE users SET name = ?, preferred_sport = ?, skill_level = ?, avatar = ? WHERE id = ?';
                    $params = [$name, $preferredSport, $skillLevel, $avatarPath, $userId];
                }
                $result = sqlsrv_query($connect, $sql, $params);
                if ($result === false) {
                    die(print_r(sqlsrv_errors(), true));
                }
                $_SESSION['user']['name'] = $name;
                $_SESSION['user']['preferred_sport'] = $preferredSport;
                $_SESSION['user']['skill_level'] = $skillLevel;
                if ($avatarPath !== null) {
                    $_SESSION['user']['avatar'] = $avatarPath;
                }
                $message = 'Your profile has been updated.';
            }
        }

        if ($action === 'join') {
            $openPlayId = (int)($_POST['open_play_id'] ?? 0);
            $slotCount = filter_var($_POST['slot_count'] ?? 1, FILTER_VALIDATE_INT);
            if ($openPlayId < 1 || $slotCount === false || $slotCount < 1 || $slotCount > 10) {
                $error = 'Choose an open play and reserve between 1 and 10 slots.';
            } else {
                if (sqlsrv_begin_transaction($connect) === false) {
                    $error = print_r(sqlsrv_errors(), true);
                } else {
                    $sql = 'SELECT op.capacity, op.status, op.play_date,
                                   COALESCE(SUM(p.slot_count), 0) AS reserved_slots,
                                   MAX(CASE WHEN p.user_id = ? THEN 1 ELSE 0 END) AS already_joined
                            FROM open_play op WITH (UPDLOCK, ROWLOCK)
                            LEFT JOIN open_play_participants p ON p.open_play_id = op.id
                            WHERE op.id = ?
                            GROUP BY op.id, op.capacity, op.status, op.play_date';
                    $params = [$userId, $openPlayId];
                    $result = sqlsrv_query($connect, $sql, $params);
                    if ($result === false) {
                        sqlsrv_rollback($connect);
                        $error = print_r(sqlsrv_errors(), true);
                    } else {
                        $play = sqlsrv_fetch_array($result, SQLSRV_FETCH_ASSOC);
                        if ($play === false) {
                            sqlsrv_rollback($connect);
                            $error = print_r(sqlsrv_errors(), true);
                        } elseif ($play === null || $play['status'] !== 'Open' || $play['play_date']->format('Y-m-d') < date('Y-m-d')) {
                            sqlsrv_rollback($connect);
                            $error = 'This open play is no longer available.';
                        } elseif ((int)$play['already_joined'] === 1) {
                            sqlsrv_rollback($connect);
                            $error = 'You have already joined this open play.';
                        } elseif ((int)$play['capacity'] - (int)$play['reserved_slots'] < $slotCount) {
                            sqlsrv_rollback($connect);
                            $error = 'There are not enough open slots for that group size.';
                        } else {
                            $sql = 'INSERT INTO open_play_participants (open_play_id, user_id, slot_count) VALUES (?, ?, ?)';
                            $params = [$openPlayId, $userId, $slotCount];
                            $result = sqlsrv_query($connect, $sql, $params);
                            if ($result === false) {
                                sqlsrv_rollback($connect);
                                $error = print_r(sqlsrv_errors(), true);
                            } elseif (sqlsrv_commit($connect) === false) {
                                sqlsrv_rollback($connect);
                                $error = print_r(sqlsrv_errors(), true);
                            } else {
                                $message = 'You joined the open play and reserved ' . $slotCount . ' slot(s).';
                            }
                        }
                    }
                }
            }
        }

        if ($action === 'leave') {
            $openPlayId = (int)($_POST['open_play_id'] ?? 0);
            $sql = 'DELETE FROM open_play_participants WHERE open_play_id = ? AND user_id = ?';
            $params = [$openPlayId, $userId];
            $result = sqlsrv_query($connect, $sql, $params);
            if ($result === false) {
                $error = print_r(sqlsrv_errors(), true);
            } else {
                $message = 'Your open-play registration was removed.';
            }
        }

        if ($action === 'book') {
            $courtId = (int)($_POST['court_id'] ?? 0);
            $date = clean($_POST['date'] ?? '');
            $time = clean($_POST['time'] ?? '');
            if (!$courtId || !$date || !$time) {
                $error = 'Choose a court, date, and time.';
            } else {
                if (sqlsrv_begin_transaction($connect) === false) {
                    $error = print_r(sqlsrv_errors(), true);
                } else {
                    $sqlSlot = 'SELECT TOP (1) id FROM court_slots WITH (UPDLOCK, ROWLOCK)
                                WHERE court_id = ? AND slot_date = ? AND start_time = ? AND status = ?';
                    $paramsSlot = [$courtId, $date, $time, 'Available'];
                    $resultSlot = sqlsrv_query($connect, $sqlSlot, $paramsSlot);
                    if ($resultSlot === false) {
                        sqlsrv_rollback($connect);
                        $error = print_r(sqlsrv_errors(), true);
                    } else {
                        $slot = sqlsrv_fetch_array($resultSlot, SQLSRV_FETCH_ASSOC);
                        if ($slot === false) {
                            sqlsrv_rollback($connect);
                            $error = print_r(sqlsrv_errors(), true);
                        } elseif ($slot === null) {
                            sqlsrv_rollback($connect);
                            $error = 'That court slot is unavailable.';
                        } else {
                            $reference = 'SP-' . strtoupper(substr(hash('sha256', uniqid((string)$userId, true)), 0, 8));
                            $sqlBooking = 'INSERT INTO court_bookings (user_id, slot_id, status, reference_code)
                                           VALUES (?, ?, ?, ?)';
                            $paramsBooking = [$userId, (int)$slot['id'], 'Confirmed', $reference];
                            $resultBooking = sqlsrv_query($connect, $sqlBooking, $paramsBooking);

                            if ($resultBooking === false) {
                                sqlsrv_rollback($connect);
                                $error = print_r(sqlsrv_errors(), true);
                            } else {
                                $sqlUpdate = 'UPDATE court_slots SET status = ? WHERE id = ?';
                                $paramsUpdate = ['Booked', (int)$slot['id']];
                                $resultUpdate = sqlsrv_query($connect, $sqlUpdate, $paramsUpdate);

                                if ($resultUpdate === false) {
                                    sqlsrv_rollback($connect);
                                    $error = print_r(sqlsrv_errors(), true);
                                } elseif (sqlsrv_commit($connect) === false) {
                                    sqlsrv_rollback($connect);
                                    $error = print_r(sqlsrv_errors(), true);
                                } else {
                                    $message = 'Court reservation confirmed. Reference: ' . $reference;
                                }
                            }
                        }
                    }
                }
            }
        }

        if (in_array($_SESSION['user']['role'], ['Venue Manager', 'Admin'], true)) {
            if ($action === 'create_open_play') {
                $title = clean($_POST['title'] ?? '');
                $venueId = (int)($_POST['venue_id'] ?? 0);
                $sportId = (int)($_POST['sport_id'] ?? 0);
                $date = clean($_POST['date'] ?? '');
                $start = clean($_POST['start_time'] ?? '');
                $end = clean($_POST['end_time'] ?? '');
                $capacity = (int)($_POST['capacity'] ?? 0);
                $fee = filter_var($_POST['fee'] ?? null, FILTER_VALIDATE_FLOAT);
                $validDate = DateTime::createFromFormat('!Y-m-d', $date);
                if ($title && $venueId && $sportId && $validDate && $validDate->format('Y-m-d') === $date &&
                    $date >= date('Y-m-d') && validTime($start) && validTime($end) &&
                    $start < $end && $capacity > 0 && $fee !== false && $fee >= 0) {
                    $sql = 'SELECT manager_id FROM venues WHERE id = ?';
                    $params = [$venueId];
                    $venueQuery = sqlsrv_query($connect, $sql, $params);
                    if ($venueQuery === false) {
                        die(print_r(sqlsrv_errors(), true));
                    } else {
                        $venueOwner = sqlsrv_fetch_array($venueQuery, SQLSRV_FETCH_ASSOC);
                        if ($venueOwner === false) {
                            die(print_r(sqlsrv_errors(), true));
                        }
                        if ($venueOwner === null || ($_SESSION['user']['role'] !== 'Admin' && (int)$venueOwner['manager_id'] !== $userId)) {
                            $error = 'Choose a venue that you are authorized to manage.';
                        } else {
                            $sql = 'INSERT INTO open_play
                                    (venue_id, sport_id, title, play_date, start_time, end_time, capacity, fee, skill_level)
                                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)';
                            $params = [
                                $venueId,
                                $sportId,
                                $title,
                                $date,
                                $start,
                                $end,
                                $capacity,
                                $fee,
                                clean($_POST['skill'] ?? 'All Levels'),
                            ];
                            $result = sqlsrv_query($connect, $sql, $params);
                            if ($result === false) {
                                $error = print_r(sqlsrv_errors(), true);
                            } else {
                                $message = 'Open-play session created.';
                            }
                        }
                    }
                } else {
                    $error = 'Complete all open-play fields.';
                }
            }

                if (in_array($action, ['update_open_play', 'delete_open_play', 'cancel_open_play'], true)) {
                    $openPlayId = filter_var($_POST['open_play_id'] ?? null, FILTER_VALIDATE_INT);
                    if ($openPlayId === false || $openPlayId === null || $openPlayId < 1) {
                        $error = 'Choose a valid open-play session.';
                    } else {
                        $sql = 'SELECT op.id, op.capacity, v.manager_id,
                                       COALESCE((SELECT SUM(p.slot_count) FROM open_play_participants p WHERE p.open_play_id = op.id), 0) AS reserved_slots
                                FROM open_play op
                                JOIN venues v ON v.id = op.venue_id
                                WHERE op.id = ?';
                        $params = [$openPlayId];
                        $result = sqlsrv_query($connect, $sql, $params);
                        if ($result === false) {
                            die(print_r(sqlsrv_errors(), true));
                        }
                        $managedPlay = sqlsrv_fetch_array($result, SQLSRV_FETCH_ASSOC);
                        if ($managedPlay === false) {
                            die(print_r(sqlsrv_errors(), true));
                        }
                        if ($managedPlay === null || ($_SESSION['user']['role'] !== 'Admin' && (int)$managedPlay['manager_id'] !== $userId)) {
                            $error = 'You do not have permission to manage this open play.';
                        } elseif ($action === 'update_open_play') {
                            $title = clean($_POST['title'] ?? '');
                            $date = clean($_POST['date'] ?? '');
                            $start = clean($_POST['start_time'] ?? '');
                            $end = clean($_POST['end_time'] ?? '');
                            $capacity = filter_var($_POST['capacity'] ?? null, FILTER_VALIDATE_INT);
                            $fee = filter_var($_POST['fee'] ?? null, FILTER_VALIDATE_FLOAT);
                            $skill = clean($_POST['skill'] ?? '');
                            $validDate = DateTime::createFromFormat('!Y-m-d', $date);
                            if ($title === '' || !$validDate || $validDate->format('Y-m-d') !== $date || $date < date('Y-m-d') ||
                                !validTime($start) || !validTime($end) || $start >= $end ||
                                $capacity === false || $capacity < (int)$managedPlay['reserved_slots'] || $fee === false || $fee < 0 ||
                                !in_array($skill, ['All Levels', 'Beginner', 'Intermediate', 'Advanced'], true)) {
                                $error = 'Enter valid session details. Capacity cannot be lower than the number of registered slots.';
                            } else {
                                $sql = 'UPDATE open_play
                                        SET title = ?, play_date = ?, start_time = ?, end_time = ?, capacity = ?, fee = ?, skill_level = ?
                                        WHERE id = ?';
                                $params = [$title, $date, $start, $end, $capacity, $fee, $skill, $openPlayId];
                                $result = sqlsrv_query($connect, $sql, $params);
                                if ($result === false) {
                                    die(print_r(sqlsrv_errors(), true));
                                }
                                $message = 'Open-play session updated.';
                            }
                        } elseif ($action === 'delete_open_play' && (int)$managedPlay['reserved_slots'] > 0) {
                            $error = 'This session has registered players. Cancel it instead to preserve their activity history.';
                        } else {
                            $newStatus = $action === 'cancel_open_play' ? 'Cancelled' : null;
                            if ($newStatus !== null) {
                                $sql = 'UPDATE open_play SET status = ? WHERE id = ?';
                                $params = [$newStatus, $openPlayId];
                            } else {
                                $sql = 'DELETE FROM open_play WHERE id = ?';
                                $params = [$openPlayId];
                            }
                            $result = sqlsrv_query($connect, $sql, $params);
                            if ($result === false) {
                                die(print_r(sqlsrv_errors(), true));
                            }
                            $message = $newStatus !== null ? 'Open-play session cancelled.' : 'Open-play session deleted.';
                        }
                    }
                }

                if ($action === 'cancel_booking') {
                    $reference = clean($_POST['reference_code'] ?? '');
                    $sql = 'SELECT b.id, b.slot_id, b.status, v.manager_id
                            FROM court_bookings b
                            JOIN court_slots cs ON cs.id = b.slot_id
                            JOIN courts c ON c.id = cs.court_id
                            JOIN venues v ON v.id = c.venue_id
                            WHERE b.reference_code = ?';
                    $params = [$reference];
                    $result = sqlsrv_query($connect, $sql, $params);
                    if ($result === false) {
                        die(print_r(sqlsrv_errors(), true));
                    }
                    $bookingToCancel = sqlsrv_fetch_array($result, SQLSRV_FETCH_ASSOC);
                    if ($bookingToCancel === false) {
                        die(print_r(sqlsrv_errors(), true));
                    }
                    if ($bookingToCancel === null || ($_SESSION['user']['role'] !== 'Admin' && (int)$bookingToCancel['manager_id'] !== $userId)) {
                        $error = 'You do not have permission to manage this court rental.';
                    } elseif ($bookingToCancel['status'] !== 'Confirmed') {
                        $error = 'This court rental is not active.';
                    } elseif (sqlsrv_begin_transaction($connect) === false) {
                        $error = print_r(sqlsrv_errors(), true);
                    } else {
                        $sql = 'UPDATE court_bookings SET status = ? WHERE id = ?';
                        $params = ['Cancelled', (int)$bookingToCancel['id']];
                        $result = sqlsrv_query($connect, $sql, $params);
                        if ($result === false) {
                            sqlsrv_rollback($connect);
                            $error = print_r(sqlsrv_errors(), true);
                        } else {
                            $sql = 'UPDATE court_slots
                                    SET status = CASE WHEN EXISTS (
                                        SELECT 1 FROM blocked_hours bh
                                        WHERE bh.court_id = court_slots.court_id
                                          AND bh.blocked_date = court_slots.slot_date
                                          AND bh.start_time < court_slots.end_time
                                          AND bh.end_time > court_slots.start_time
                                    ) THEN ? ELSE ? END
                                    WHERE id = ? AND status = ?';
                            $params = ['Unavailable', 'Available', (int)$bookingToCancel['slot_id'], 'Booked'];
                            $result = sqlsrv_query($connect, $sql, $params);
                            if ($result === false) {
                                sqlsrv_rollback($connect);
                                $error = print_r(sqlsrv_errors(), true);
                            } elseif (sqlsrv_commit($connect) === false) {
                                sqlsrv_rollback($connect);
                                $error = print_r(sqlsrv_errors(), true);
                            } else {
                                $message = 'Court rental cancelled.';
                            }
                        }
                    }
                }

            if ($action === 'block_hours') {
                $courtId = (int)($_POST['court_id'] ?? 0);
                $date = clean($_POST['date'] ?? '');
                $start = clean($_POST['start_time'] ?? '');
                $end = clean($_POST['end_time'] ?? '');
                $reason = clean($_POST['reason'] ?? '');
                if ($courtId && $date && validTime($start) && validTime($end) && $start < $end) {
                    $sql = 'SELECT v.manager_id FROM courts c JOIN venues v ON v.id = c.venue_id WHERE c.id = ?';
                    $params = [$courtId];
                    $courtOwnerQuery = sqlsrv_query($connect, $sql, $params);
                    if ($courtOwnerQuery === false) {
                        die(print_r(sqlsrv_errors(), true));
                    } else {
                        $courtOwner = sqlsrv_fetch_array($courtOwnerQuery, SQLSRV_FETCH_ASSOC);
                        if ($courtOwner === false) {
                            die(print_r(sqlsrv_errors(), true));
                        }
                        if ($courtOwner === null || ($_SESSION['user']['role'] !== 'Admin' && (int)$courtOwner['manager_id'] !== $userId)) {
                            $error = 'Choose a court that you are authorized to manage.';
                        } else {
                            $sql = 'INSERT INTO blocked_hours (court_id, blocked_date, start_time, end_time, reason)
                                    VALUES (?, ?, ?, ?, ?)';
                            $params = [$courtId, $date, $start, $end, $reason];
                            $result = sqlsrv_query($connect, $sql, $params);
                            if ($result === false) {
                                $error = print_r(sqlsrv_errors(), true);
                            } else {
                                $sqlUpdate = 'UPDATE court_slots SET status = ?
                                              WHERE court_id = ? AND slot_date = ? AND start_time >= ? AND start_time < ?';
                                $paramsUpdate = ['Unavailable', $courtId, $date, $start, $end];
                                $resultUpdate = sqlsrv_query($connect, $sqlUpdate, $paramsUpdate);
                                if ($resultUpdate === false) {
                                    $error = print_r(sqlsrv_errors(), true);
                                } else {
                                    $message = 'Unavailable hours have been blocked.';
                                }
                            }
                        }
                    }
                } else {
                    $error = 'Complete all unavailable-hours fields with a valid time range.';
                }
            }
        }
    }
}

$user = $_SESSION['user'] ?? null;
$view = $_GET['view'] ?? 'home';

$venues = [];
$courts = [];
$openPlays = [];
$sports = [];
$joinedIds = [];
$bookings = [];
$managerBookings = [];
$managedOpenPlays = [];
$joinedActivities = [];
$openPlayRosters = [];
$managedVenues = [];
$managedCourts = [];
$availabilitySlots = [];
$selectedCourtId = (int)($_GET['court_id'] ?? $_POST['court_id'] ?? $_GET['court'] ?? 0);
$selectedDate = (string)($_GET['date'] ?? $_POST['date'] ?? date('Y-m-d'));
$courtNameFilter = trim((string)($_GET['court_name'] ?? ''));
$locationFilter = trim((string)($_GET['location'] ?? ''));
$openPlayVenueFilter = (int)($_GET['venue_id'] ?? 0);
$openPlayDateFilter = trim((string)($_GET['play_date'] ?? ''));

if ($connect !== false) {
    $sql = 'SELECT * FROM venues ORDER BY name';
    $result = sqlsrv_query($connect, $sql);
    if ($result === false) {
        die(print_r(sqlsrv_errors(), true));
    }
    while ($row = sqlsrv_fetch_array($result, SQLSRV_FETCH_ASSOC)) {
        $venues[] = $row;
        if ($user && ($user['role'] === 'Admin' || (int)$row['manager_id'] === (int)$user['id'])) {
            $managedVenues[] = $row;
        }
    }

    $sql = 'SELECT c.id, c.venue_id, c.sport_id, c.name, c.hourly_rate,
                   CONVERT(varchar(8), c.opening_time, 108) AS opening_time,
                   CONVERT(varchar(8), c.closing_time, 108) AS closing_time,
                   c.status, v.name AS venue_name, s.name AS sport_name
            FROM courts c
            JOIN venues v ON v.id = c.venue_id
            JOIN sports s ON s.id = c.sport_id
            WHERE c.status = ?
              AND (? = ? OR c.name LIKE ?)
              AND (? = ? OR v.location LIKE ?)
            ORDER BY v.name, c.name';
    $params = [
        'Active',
        $courtNameFilter,
        '',
        '%' . $courtNameFilter . '%',
        $locationFilter,
        '',
        '%' . $locationFilter . '%',
    ];
    $result = sqlsrv_query($connect, $sql, $params);
    if ($result === false) {
        die(print_r(sqlsrv_errors(), true));
    }
    while ($row = sqlsrv_fetch_array($result, SQLSRV_FETCH_ASSOC)) {
        $courts[] = $row;
        if ($user && ($user['role'] === 'Admin' || (int)$row['venue_id'] > 0)) {
            foreach ($managedVenues as $managedVenue) {
                if ((int)$managedVenue['id'] === (int)$row['venue_id']) {
                    $managedCourts[] = $row;
                    break;
                }
            }
        }
    }

    $sql = 'SELECT * FROM sports ORDER BY name';
    $result = sqlsrv_query($connect, $sql);
    if ($result === false) {
        die(print_r(sqlsrv_errors(), true));
    }
    while ($row = sqlsrv_fetch_array($result, SQLSRV_FETCH_ASSOC)) {
        $sports[] = $row;
    }
    if ($selectedCourtId === 0 && $courts) {
        $selectedCourtId = (int)$courts[0]['id'];
    } elseif ($selectedCourtId > 0) {
        $selectedCourtFound = false;
        foreach ($courts as $court) {
            if ((int)$court['id'] === $selectedCourtId) {
                $selectedCourtFound = true;
                break;
            }
        }
        if (!$selectedCourtFound) {
            $selectedCourtId = $courts ? (int)$courts[0]['id'] : 0;
        }
    }

    if ($view === 'courts' && $selectedCourtId > 0) {
        $dateValue = DateTime::createFromFormat('!Y-m-d', $selectedDate);
        $validDate = $dateValue && $dateValue->format('Y-m-d') === $selectedDate;
        if ($validDate && $selectedDate >= date('Y-m-d')) {
            $sql = 'SELECT CONVERT(varchar(8), opening_time, 108) AS opening_time,
                           CONVERT(varchar(8), closing_time, 108) AS closing_time
                    FROM courts WHERE id = ? AND status = ?';
            $params = [$selectedCourtId, 'Active'];
            $courtCheck = sqlsrv_query($connect, $sql, $params);
            if ($courtCheck === false) {
                die(print_r(sqlsrv_errors(), true));
            }
            $courtSchedule = sqlsrv_fetch_array($courtCheck, SQLSRV_FETCH_ASSOC);
            if ($courtSchedule === false) {
                die(print_r(sqlsrv_errors(), true));
            }
            if ($courtSchedule) {
                $openingHour = (int)substr($courtSchedule['opening_time'], 0, 2);
                $closingHour = (int)substr($courtSchedule['closing_time'], 0, 2);
                for ($hour = $openingHour; $hour < $closingHour; $hour++) {
                    $startTime = sprintf('%02d:00:00', $hour);
                    $endTime = sprintf('%02d:00:00', $hour + 1);
                    if ($selectedDate === date('Y-m-d') && $startTime <= date('H:i:s')) {
                        continue;
                    }

                    $sql = 'SELECT TOP (1) id FROM blocked_hours
                            WHERE court_id = ? AND blocked_date = ?
                              AND start_time < ? AND end_time > ?';
                    $params = [$selectedCourtId, $selectedDate, $endTime, $startTime];
                    $blocked = sqlsrv_query($connect, $sql, $params);
                    if ($blocked === false) {
                        die(print_r(sqlsrv_errors(), true));
                    }
                    $blockedRow = sqlsrv_fetch_array($blocked, SQLSRV_FETCH_ASSOC);
                    if ($blockedRow === false) {
                        die(print_r(sqlsrv_errors(), true));
                    }
                    $status = $blockedRow ? 'Unavailable' : 'Available';

                    $sql = 'IF NOT EXISTS (
                                SELECT 1 FROM court_slots WITH (UPDLOCK, HOLDLOCK)
                                WHERE court_id = ? AND slot_date = ? AND start_time = ?
                            )
                            INSERT INTO court_slots (court_id, slot_date, start_time, end_time, status)
                            VALUES (?, ?, ?, ?, ?)';
                    $params = [
                        $selectedCourtId,
                        $selectedDate,
                        $startTime,
                        $selectedCourtId,
                        $selectedDate,
                        $startTime,
                        $endTime,
                        $status,
                    ];
                    $result = sqlsrv_query($connect, $sql, $params);
                    if ($result === false) {
                        die(print_r(sqlsrv_errors(), true));
                    }
                }
            }
        }

        if ($validDate) {
            $sql = 'SELECT id,
                           CONVERT(varchar(8), start_time, 108) AS start_time,
                           CONVERT(varchar(8), end_time, 108) AS end_time,
                           status
                    FROM court_slots
                    WHERE court_id = ? AND slot_date = ?
                      AND start_time >= (SELECT opening_time FROM courts WHERE id = ?)
                      AND end_time <= (SELECT closing_time FROM courts WHERE id = ?)
                    ORDER BY start_time';
            $params = [$selectedCourtId, $selectedDate, $selectedCourtId, $selectedCourtId];
            $slotQuery = sqlsrv_query($connect, $sql, $params);
            if ($slotQuery === false) {
                die(print_r(sqlsrv_errors(), true));
            }
            while ($row = sqlsrv_fetch_array($slotQuery, SQLSRV_FETCH_ASSOC)) {
                $availabilitySlots[] = $row;
            }
        }
    }

    $sql = 'SELECT op.id, op.venue_id, op.sport_id, op.title,
                   CONVERT(varchar(10), op.play_date, 23) AS play_date,
                   CONVERT(varchar(8), op.start_time, 108) AS start_time,
                   CONVERT(varchar(8), op.end_time, 108) AS end_time,
                   op.capacity, op.fee, op.skill_level, op.status,
                   v.name AS venue_name, s.name AS sport_name,
                   (op.capacity - COALESCE((SELECT SUM(p.slot_count) FROM open_play_participants p WHERE p.open_play_id = op.id), 0)) AS spots_left
            FROM open_play op
            JOIN venues v ON v.id = op.venue_id
            JOIN sports s ON s.id = op.sport_id
            WHERE op.status = ? AND op.play_date >= ?';
    $params = ['Open', date('Y-m-d')];
    if ($openPlayVenueFilter > 0) {
        $sql .= ' AND op.venue_id = ?';
        $params[] = $openPlayVenueFilter;
    }
    if ($openPlayDateFilter !== '') {
        $dateValue = DateTime::createFromFormat('!Y-m-d', $openPlayDateFilter);
        if (!$dateValue || $dateValue->format('Y-m-d') !== $openPlayDateFilter) {
            $error = 'Choose a valid open-play date.';
            $openPlayDateFilter = '';
        } else {
            $sql .= ' AND op.play_date = ?';
            $params[] = $openPlayDateFilter;
        }
    }
    $sql .= ' ORDER BY op.play_date, op.start_time';
    $openPlayQuery = sqlsrv_query($connect, $sql, $params);
    if ($openPlayQuery === false) {
        die(print_r(sqlsrv_errors(), true));
    }
    while ($row = sqlsrv_fetch_array($openPlayQuery, SQLSRV_FETCH_ASSOC)) {
        $openPlays[] = $row;
    }

    $sql = 'SELECT p.open_play_id, u.name, p.slot_count
            FROM open_play_participants p
            JOIN users u ON u.id = p.user_id
            WHERE p.open_play_id IN (
                SELECT id FROM open_play WHERE status = ? AND play_date >= ?
            )
            ORDER BY p.open_play_id, u.name';
    $params = ['Open', date('Y-m-d')];
    $rosterQuery = sqlsrv_query($connect, $sql, $params);
    if ($rosterQuery === false) {
        die(print_r(sqlsrv_errors(), true));
    }
    while ($row = sqlsrv_fetch_array($rosterQuery, SQLSRV_FETCH_ASSOC)) {
        $openPlayRosters[(int)$row['open_play_id']][] = $row;
    }

    if ($user) {
        $sql = 'SELECT open_play_id FROM open_play_participants WHERE user_id = ?';
        $params = [(int)$user['id']];
        $joinedQuery = sqlsrv_query($connect, $sql, $params);
        if ($joinedQuery === false) {
            die(print_r(sqlsrv_errors(), true));
        }
        while ($row = sqlsrv_fetch_array($joinedQuery, SQLSRV_FETCH_ASSOC)) {
            $joinedIds[] = $row['open_play_id'];
        }

        $sql = 'SELECT b.reference_code, b.status, b.created_at, c.name AS court_name, c.hourly_rate,
                       CONVERT(varchar(10), cs.slot_date, 23) AS slot_date,
                       CONVERT(varchar(8), cs.start_time, 108) AS start_time
                FROM court_bookings b
                JOIN court_slots cs ON cs.id = b.slot_id
                JOIN courts c ON c.id = cs.court_id
                WHERE b.user_id = ?
                ORDER BY cs.slot_date, cs.start_time';
        $params = [(int)$user['id']];
        $bookingQuery = sqlsrv_query($connect, $sql, $params);
        if ($bookingQuery === false) {
            die(print_r(sqlsrv_errors(), true));
        }
        while ($row = sqlsrv_fetch_array($bookingQuery, SQLSRV_FETCH_ASSOC)) {
            $bookings[] = $row;
        }

        $sql = 'SELECT op.id, op.title, op.status, op.fee, v.name AS venue_name,
                       p.slot_count, p.joined_at,
                       CONVERT(varchar(10), op.play_date, 23) AS play_date,
                       CONVERT(varchar(8), op.start_time, 108) AS start_time
                FROM open_play_participants p
                JOIN open_play op ON op.id = p.open_play_id
                JOIN venues v ON v.id = op.venue_id
                WHERE p.user_id = ?
                ORDER BY op.play_date, op.start_time';
        $params = [(int)$user['id']];
        $joinedActivityQuery = sqlsrv_query($connect, $sql, $params);
        if ($joinedActivityQuery === false) {
            die(print_r(sqlsrv_errors(), true));
        }
        while ($row = sqlsrv_fetch_array($joinedActivityQuery, SQLSRV_FETCH_ASSOC)) {
            $joinedActivities[] = $row;
        }
    }

    if ($user && in_array($user['role'], ['Venue Manager', 'Admin'], true)) {
        $sql = 'SELECT b.reference_code, b.status, u.name AS player_name, c.name AS court_name,
                       c.hourly_rate, v.manager_id,
                       CONVERT(varchar(10), cs.slot_date, 23) AS slot_date,
                       CONVERT(varchar(8), cs.start_time, 108) AS start_time
                FROM court_bookings b
                JOIN users u ON u.id = b.user_id
                JOIN court_slots cs ON cs.id = b.slot_id
                JOIN courts c ON c.id = cs.court_id
                JOIN venues v ON v.id = c.venue_id';
        $params = [];
        if ($user['role'] !== 'Admin') {
            $sql .= ' WHERE v.manager_id = ?';
            $params[] = (int)$user['id'];
        }
        $sql .= ' ORDER BY cs.slot_date, cs.start_time';
        $result = sqlsrv_query($connect, $sql, $params);
        if ($result === false) {
            die(print_r(sqlsrv_errors(), true));
        }
        while ($row = sqlsrv_fetch_array($result, SQLSRV_FETCH_ASSOC)) {
            $managerBookings[] = $row;
        }

        $sql = 'SELECT op.id, op.title, op.venue_id, op.sport_id, op.capacity, op.fee, op.skill_level, op.status,
                       v.name AS venue_name, v.manager_id,
                       COALESCE((SELECT SUM(p.slot_count) FROM open_play_participants p WHERE p.open_play_id = op.id), 0) AS reserved_slots,
                       CONVERT(varchar(10), op.play_date, 23) AS play_date,
                       CONVERT(varchar(8), op.start_time, 108) AS start_time,
                       CONVERT(varchar(8), op.end_time, 108) AS end_time
                FROM open_play op
                JOIN venues v ON v.id = op.venue_id';
        $params = [];
        if ($user['role'] !== 'Admin') {
            $sql .= ' WHERE v.manager_id = ?';
            $params[] = (int)$user['id'];
        }
        $sql .= ' ORDER BY op.play_date, op.start_time';
        $result = sqlsrv_query($connect, $sql, $params);
        if ($result === false) {
            die(print_r(sqlsrv_errors(), true));
        }
        while ($row = sqlsrv_fetch_array($result, SQLSRV_FETCH_ASSOC)) {
            $managedOpenPlays[] = $row;
        }
    }
}
?>
<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>PlayTogether | Sports Hub 2026</title>
    <link rel="stylesheet" href="project.css">
</head>
<body>
<nav class="nav">
    <a class="brand" href="?view=home">PLAY<span>TOGETHER</span></a>
    <div class="navlinks">
        <a class="<?php echo $view === 'open-play' ? 'active' : ''; ?> hide-mobile" href="?view=open-play">Open Play</a>
        <a class="<?php echo $view === 'courts' ? 'active' : ''; ?> hide-mobile" href="?view=courts">Court Rental</a>
        <?php if ($user): ?>
            <a href="?view=dashboard">Hi, <?php echo clean(explode(' ', $user['name'])[0]); ?></a>
            <form method="post" style="display:inline"><input type="hidden" name="action" value="logout"><button class="btn outline" type="submit">Logout</button></form>
        <?php else: ?>
            <a href="?view=login">Login</a>
            <a class="btn lime" href="?view=register">Register</a>
        <?php endif; ?>
    </div>
</nav>

<?php if ($message): ?><div class="alert ok"><?php echo clean($message); ?></div><?php endif; ?>
<?php if ($error): ?><div class="alert err"><?php echo clean($error); ?></div><?php endif; ?>

<?php if ($view === 'home'): ?>
<main>
    <section class="hero">
        <div class="hero-copy">
            <div class="eyebrow">Sports Hub and Community</div>
            <h1>Play Together.<br>Grow Together.</h1>
            <p>Discover courts, join open play, and meet players near you.</p>
            <a class="btn lime" href="?view=open-play">Explore Open Play</a>
        </div>
    </section>
    <section class="container" style="padding-top:15px">
        <div class="section-head"><h2>Featured Courts</h2><a href="?view=courts">View all courts</a></div>
        <div class="grid">
            <?php foreach (array_slice($courts, 0, 2) as $index => $court): ?>
            <article class="card">
                <div class="card-image <?php echo $index === 0 ? 'pick' : 'bad'; ?>"><div class="court-lines"></div></div>
                <div class="card-body">
                    <span class="tag"><?php echo clean($court['sport_name']); ?></span>
                    <h3 style="margin-top:10px"><?php echo clean($court['name']); ?></h3>
                    <div class="meta"><?php echo clean($court['venue_name']); ?></div>
                    <div class="price-row"><span class="price">₱<?php echo number_format((float)$court['hourly_rate']); ?></span><a class="btn green" href="?view=courts&amp;court=<?php echo (int)$court['id']; ?>">View Court</a></div>
                </div>
            </article>
            <?php endforeach; ?>
        </div>
    </section>
</main>

<?php elseif ($view === 'open-play'): ?>
<main class="container">
    <div class="section-head"><div><div class="eyebrow" style="color:var(--green)">Upcoming games</div><h2>Open Play</h2></div></div>
    <form method="get" class="filters">
        <input type="hidden" name="view" value="open-play">
        <select name="venue_id"><option value="0">All venues</option><?php foreach ($venues as $venue): ?><option value="<?php echo (int)$venue['id']; ?>" <?php echo $openPlayVenueFilter === (int)$venue['id'] ? 'selected' : ''; ?>><?php echo clean($venue['name']); ?></option><?php endforeach; ?></select>
        <input type="date" name="play_date" min="<?php echo clean(date('Y-m-d')); ?>" value="<?php echo clean($openPlayDateFilter); ?>" aria-label="Filter open play by date">
        <button class="btn green" type="submit">Filter Games</button>
        <a class="btn outline" href="?view=open-play">Clear</a>
    </form>
    <div class="grid">
        <?php foreach ($openPlays as $play): ?>
        <article class="card">
            <div class="card-image pick"><div class="court-lines"></div></div>
            <div class="card-body">
                <span class="tag"><?php echo clean($play['skill_level']); ?></span>
                <h3 style="margin-top:10px"><?php echo clean($play['title']); ?></h3>
                <div class="meta"><?php echo clean($play['venue_name']); ?> · <?php echo clean(date('F j, Y', strtotime($play['play_date']))); ?></div>
                <div class="meta" style="margin-top:5px"><?php echo clean(date('g:i A', strtotime($play['start_time']))); ?> - <?php echo clean(date('g:i A', strtotime($play['end_time']))); ?> · <?php echo (int)$play['spots_left']; ?> spots left</div>
                <div class="roster"><strong>Registered players</strong><?php if (!empty($openPlayRosters[(int)$play['id']])): ?><?php foreach ($openPlayRosters[(int)$play['id']] as $rosterMember): ?><span class="tag"><?php echo clean($rosterMember['name']); ?> · <?php echo (int)$rosterMember['slot_count']; ?> slot(s)</span><?php endforeach; ?><?php else: ?><span class="meta">No players yet.</span><?php endif; ?></div>
                <div class="price-row">
                    <span class="price">₱<?php echo number_format((float)$play['fee']); ?></span>
                    <?php if ($user && in_array((int)$play['id'], array_map('intval', $joinedIds), true)): ?>
                        <form method="post"><input type="hidden" name="action" value="leave"><input type="hidden" name="open_play_id" value="<?php echo (int)$play['id']; ?>"><button class="btn outline" type="submit">Leave</button></form>
                    <?php elseif ($user): ?>
                        <form method="post" class="join-form"><input type="hidden" name="action" value="join"><input type="hidden" name="open_play_id" value="<?php echo (int)$play['id']; ?>"><label>Slots <select name="slot_count" <?php echo (int)$play['spots_left'] < 1 ? 'disabled' : ''; ?>><?php for ($slotCount = 1; $slotCount <= min(10, max(0, (int)$play['spots_left'])); $slotCount++): ?><option value="<?php echo $slotCount; ?>"><?php echo $slotCount; ?></option><?php endfor; ?></select></label><button class="btn green" type="submit" <?php echo (int)$play['spots_left'] < 1 ? 'disabled' : ''; ?>>Join Game</button></form>
                    <?php else: ?>
                        <a class="btn green" href="?view=login">Join Game</a>
                    <?php endif; ?>
                </div>
            </div>
        </article>
        <?php endforeach; ?>
        <?php if (!$openPlays): ?><p class="meta">No open-play sessions match those filters.</p><?php endif; ?>
    </div>
</main>

<?php elseif ($view === 'courts'): ?>
<main class="container">
    <div class="section-head"><div><div class="eyebrow" style="color:var(--green)">Reserve a court</div><h2>Court Rental</h2></div></div>
    <div class="grid" style="grid-template-columns:1fr 1fr">
        <article class="card">
            <div class="card-image bad"><div class="court-lines"></div></div>
            <div class="card-body">
                <?php foreach ($courts as $court): ?>
                    <p><strong><?php echo clean($court['name']); ?></strong><br><span class="meta"><?php echo clean($court['venue_name']); ?> · <?php echo clean($court['sport_name']); ?> · ₱<?php echo number_format((float)$court['hourly_rate']); ?>/hour<br>Open <?php echo clean(date('g:i A', strtotime($court['opening_time']))); ?>–<?php echo clean(date('g:i A', strtotime($court['closing_time']))); ?></span></p>
                <?php endforeach; ?>
                <?php if (!$courts): ?><p class="meta">No active courts match those filters.</p><?php endif; ?>
            </div>
        </article>
        <article class="panel" style="background:white">
            <h3>Choose a date and time</h3>
            <form method="get" class="availability-filter">
                <input type="hidden" name="view" value="courts">
                <div class="form-row"><label for="court-name-filter">Court name</label><input id="court-name-filter" name="court_name" value="<?php echo clean($courtNameFilter); ?>" placeholder="Search court names"></div>
                <div class="form-row"><label for="location-filter">Location</label><input id="location-filter" name="location" value="<?php echo clean($locationFilter); ?>" placeholder="Search venue location"></div>
                <div class="form-row"><label for="court-choice">Court</label><select id="court-choice" name="court_id" required><?php foreach ($courts as $court): ?><option value="<?php echo (int)$court['id']; ?>" <?php echo $selectedCourtId === (int)$court['id'] ? 'selected' : ''; ?>><?php echo clean($court['name']); ?> · <?php echo clean($court['venue_name']); ?></option><?php endforeach; ?></select></div>
                <div class="form-row"><label for="court-date">Date</label><input id="court-date" type="date" name="date" min="<?php echo clean(date('Y-m-d')); ?>" value="<?php echo clean($selectedDate); ?>" required></div>
                <button class="btn outline" type="submit" <?php echo !$courts ? 'disabled' : ''; ?>>Check Availability</button>
                <a class="btn outline" href="?view=courts">Clear filters</a>
            </form>
            <?php if (!$courts): ?><p class="meta">Try another court name or location.</p><?php endif; ?>
            <?php if ($user): ?>
            <form method="post" class="booking-form">
                <input type="hidden" name="action" value="book">
                <input type="hidden" name="court_id" value="<?php echo $selectedCourtId; ?>">
                <input type="hidden" name="date" value="<?php echo clean($selectedDate); ?>">
                <div class="slots">
                    <?php foreach ($availabilitySlots as $slot): ?>
                    <?php $isAvailable = $slot['status'] === 'Available'; ?>
                    <label class="slot<?php echo $isAvailable ? '' : ' booked'; ?>">
                        <input type="radio" name="time" value="<?php echo clean($slot['start_time']); ?>" <?php echo $isAvailable ? 'required' : 'disabled'; ?>>
                        <span><?php echo clean(date('g:i A', strtotime($slot['start_time']))); ?></span>
                        <small><?php echo $isAvailable ? 'Open' : clean($slot['status']); ?></small>
                    </label>
                    <?php endforeach; ?>
                </div>
                <?php if (!$availabilitySlots): ?><p class="meta">No time slots are available for this date. Try another date.</p><?php endif; ?>
                <button class="btn green" style="width:100%;margin-top:14px" type="submit" <?php echo !$availabilitySlots ? 'disabled' : ''; ?>>Confirm Booking</button>
            </form>
            <?php else: ?>
            <p class="meta">Please log in to reserve a court.</p><a class="btn green" href="?view=login">Login</a>
            <div class="slots">
                <?php foreach ($availabilitySlots as $slot): ?>
                <div class="slot<?php echo $slot['status'] === 'Available' ? '' : ' booked'; ?>"><?php echo clean(date('g:i A', strtotime($slot['start_time']))); ?><br><small><?php echo clean($slot['status']); ?></small></div>
                <?php endforeach; ?>
            </div>
            <?php endif; ?>
        </article>
    </div>
</main>

<?php elseif ($view === 'login' || $view === 'register'): ?>
<main class="auth-wrap">
    <aside class="auth-side"><div class="eyebrow">2026 Sports Community</div><h1>Find your<br>next game.</h1><p>Join open plays and reserve courts.</p></aside>
    <section class="auth-form">
        <h1><?php echo $view === 'login' ? 'Welcome back' : 'Create account'; ?></h1>
        <?php if ($view === 'register'): ?>
        <form method="post">
            <input type="hidden" name="action" value="register">
            <div class="form-row"><input name="name" placeholder="Full name" required></div>
            <div class="form-row"><input type="email" name="email" placeholder="Email address" required></div>
            <div class="form-row"><input type="password" name="password" placeholder="Password (minimum 6 characters)" minlength="6" required></div>
            <div class="form-row"><select name="role"><option>Player</option><option>Venue Manager</option></select></div>
            <div class="form-row"><select name="sport"><?php foreach ($sports as $sport): ?><option><?php echo clean($sport['name']); ?></option><?php endforeach; ?></select></div>
            <div class="form-row"><select name="skill"><option>Beginner</option><option>Intermediate</option><option>Advanced</option></select></div>
            <button class="btn green" type="submit" style="width:100%">Create Account</button>
        </form>
        <?php else: ?>
        <form method="post">
            <input type="hidden" name="action" value="login">
            <div class="form-row"><input type="email" name="email" placeholder="Email address" required></div>
            <div class="form-row"><input type="password" name="password" placeholder="Password" required></div>
            <button class="btn green" type="submit" style="width:100%">Login</button>
        </form>
        <?php endif; ?>
        <div style="margin-top:18px"><a href="?view=<?php echo $view === 'login' ? 'register' : 'login'; ?>"><?php echo $view === 'login' ? 'Create an account' : 'Already have an account? Login'; ?></a></div>
    </section>
</main>

<?php elseif ($view === 'dashboard'): ?>
<?php if (!$user) { redirect('login'); } ?>
<main class="container">
    <div class="dashboard">
        <aside class="sidebar">
            <strong><?php echo clean($user['name']); ?></strong><div class="meta" style="color:#b8c6be;margin-bottom:16px"><?php echo clean($user['role']); ?></div>
            <a class="active" href="?view=dashboard">Overview</a><a href="?view=open-play">Open Plays</a><a href="?view=courts">Court Rental</a>
            <?php if (in_array($user['role'], ['Venue Manager','Admin'], true)): ?><a href="?view=manager">Venue Management</a><?php endif; ?>
            <?php if ($user['role'] === 'Admin'): ?><a href="?view=admin">Admin Controls</a><?php endif; ?>
        </aside>
        <section class="dash-main">
            <div class="profile-heading">
                <?php if (!empty($user['avatar'])): ?><img class="avatar" src="<?php echo clean($user['avatar']); ?>" alt="Profile avatar"><?php else: ?><div class="avatar avatar-placeholder"><?php echo clean(strtoupper(substr($user['name'], 0, 1))); ?></div><?php endif; ?>
                <div><div class="eyebrow" style="color:var(--green)">Player dashboard</div><h2>Hello, <?php echo clean(explode(' ', $user['name'])[0]); ?>!</h2></div>
            </div>
            <div class="stats"><div class="stat"><strong><?php echo count($bookings); ?></strong><span>Court bookings</span></div><div class="stat"><strong><?php echo count($joinedIds); ?></strong><span>Open plays</span></div><div class="stat"><strong><?php echo clean($user['skill_level'] ?: 'Beginner'); ?></strong><span>Skill level</span></div></div>
            <section class="panel profile-panel"><h3>Edit Profile</h3><form method="post" enctype="multipart/form-data">
                <input type="hidden" name="action" value="update_profile">
                <div class="form-row"><label for="profile-name">Name</label><input id="profile-name" name="name" value="<?php echo clean($user['name']); ?>" required></div>
                <div class="form-row"><label for="profile-avatar">Avatar image (JPEG, PNG, WebP, or GIF; max 5 MB)</label><input id="profile-avatar" type="file" name="avatar" accept="image/jpeg,image/png,image/webp,image/gif"></div>
                <div class="form-row"><label for="profile-sport">Preferred sport</label><select id="profile-sport" name="preferred_sport" required><?php foreach ($sports as $sport): ?><option value="<?php echo clean($sport['name']); ?>" <?php echo $user['preferred_sport'] === $sport['name'] ? 'selected' : ''; ?>><?php echo clean($sport['name']); ?></option><?php endforeach; ?></select></div>
                <div class="form-row"><label for="profile-skill">Skill level</label><select id="profile-skill" name="skill_level"><option <?php echo $user['skill_level'] === 'Beginner' ? 'selected' : ''; ?>>Beginner</option><option <?php echo $user['skill_level'] === 'Intermediate' ? 'selected' : ''; ?>>Intermediate</option><option <?php echo $user['skill_level'] === 'Advanced' ? 'selected' : ''; ?>>Advanced</option></select></div>
                <button class="btn green" type="submit">Save Profile</button>
            </form></section>
            <h3>Upcoming Bookings and Open Plays</h3>
            <div class="table-wrap"><table class="table"><thead><tr><th>Activity</th><th>Date</th><th>Details</th><th>Receipt / Status</th></tr></thead><tbody>
            <?php $hasUpcoming = false; foreach ($bookings as $booking): if ($booking['slot_date'] >= date('Y-m-d') && $booking['status'] === 'Confirmed'): $hasUpcoming = true; ?>
            <tr><td><?php echo clean($booking['court_name']); ?></td><td><?php echo clean(date('M j, Y', strtotime($booking['slot_date']))); ?></td><td><?php echo clean(date('g:i A', strtotime($booking['start_time']))); ?></td><td><?php echo clean($booking['reference_code']); ?> · ₱<?php echo number_format((float)$booking['hourly_rate'], 2); ?></td></tr>
            <?php endif; endforeach; ?>
            <?php foreach ($joinedActivities as $activity): if ($activity['play_date'] >= date('Y-m-d') && $activity['status'] === 'Open'): $hasUpcoming = true; ?>
            <tr><td><?php echo clean($activity['title']); ?></td><td><?php echo clean(date('M j, Y', strtotime($activity['play_date']))); ?></td><td><?php echo clean($activity['venue_name']); ?> · <?php echo (int)$activity['slot_count']; ?> slot(s)</td><td>Open Play · ₱<?php echo number_format((float)$activity['fee'] * (int)$activity['slot_count'], 2); ?></td></tr>
            <?php endif; endforeach; ?>
            <?php if (!$hasUpcoming): ?><tr><td colspan="4">No upcoming bookings or open-play sessions.</td></tr><?php endif; ?>
            </tbody></table></div>
            <h3 style="margin-top:26px">Past Activity and Receipts</h3>
            <div class="table-wrap"><table class="table"><thead><tr><th>Activity</th><th>Date</th><th>Receipt details</th><th>Status</th></tr></thead><tbody>
            <?php $hasPast = false; foreach ($bookings as $booking): if ($booking['slot_date'] < date('Y-m-d') || $booking['status'] !== 'Confirmed'): $hasPast = true; ?>
            <tr><td><?php echo clean($booking['court_name']); ?></td><td><?php echo clean(date('M j, Y', strtotime($booking['slot_date']))); ?></td><td><?php echo clean(date('g:i A', strtotime($booking['start_time']))); ?> · <?php echo clean($booking['reference_code']); ?> · ₱<?php echo number_format((float)$booking['hourly_rate'], 2); ?></td><td><?php echo clean($booking['status']); ?></td></tr>
            <?php endif; endforeach; ?>
            <?php foreach ($joinedActivities as $activity): if ($activity['play_date'] < date('Y-m-d') || $activity['status'] !== 'Open'): $hasPast = true; ?>
            <tr><td><?php echo clean($activity['title']); ?></td><td><?php echo clean(date('M j, Y', strtotime($activity['play_date']))); ?></td><td><?php echo clean($activity['venue_name']); ?> · <?php echo (int)$activity['slot_count']; ?> slot(s) · ₱<?php echo number_format((float)$activity['fee'] * (int)$activity['slot_count'], 2); ?></td><td><?php echo clean($activity['status'] === 'Open' ? 'Completed' : $activity['status']); ?></td></tr>
            <?php endif; endforeach; ?>
            <?php if (!$hasPast): ?><tr><td colspan="4">No past activity yet.</td></tr><?php endif; ?>
            </tbody></table></div>
        </section>
    </div>
</main>

<?php elseif ($view === 'manager'): ?>
<?php if (!$user || !in_array($user['role'], ['Venue Manager','Admin'], true)) { redirect('dashboard'); } ?>
<main class="container">
    <div class="section-head"><div><div class="eyebrow" style="color:var(--green)">Facility controls</div><h2>Venue Management</h2></div></div>
    <div class="venue-panel">
        <section class="panel"><h3>Create Open Play</h3><form method="post">
            <input type="hidden" name="action" value="create_open_play">
            <div class="form-row"><input name="title" placeholder="Session title" required></div>
            <div class="form-row"><select name="venue_id" required><?php foreach ($managedVenues as $venue): ?><option value="<?php echo (int)$venue['id']; ?>"><?php echo clean($venue['name']); ?></option><?php endforeach; ?></select></div>
            <div class="form-row"><select name="sport_id"><?php foreach ($sports as $sport): ?><option value="<?php echo (int)$sport['id']; ?>"><?php echo clean($sport['name']); ?></option><?php endforeach; ?></select></div>
            <div class="form-row"><input type="date" name="date" required></div>
            <div class="form-row"><input type="time" name="start_time" required><input type="time" name="end_time" required style="margin-top:8px"></div>
            <div class="form-row"><input type="number" name="capacity" min="1" value="12" required></div>
            <div class="form-row"><input type="number" name="fee" min="0" step="1" value="200" required></div>
            <div class="form-row"><select name="skill"><option>All Levels</option><option>Beginner</option><option>Intermediate</option><option>Advanced</option></select></div>
            <button class="btn green" type="submit">Create Session</button>
        </form></section>
        <section class="panel"><h3>Block Unavailable Hours</h3><form method="post">
            <input type="hidden" name="action" value="block_hours">
            <div class="form-row"><select name="court_id"><?php foreach ($managedCourts as $court): ?><option value="<?php echo (int)$court['id']; ?>"><?php echo clean($court['name']); ?></option><?php endforeach; ?></select></div>
            <div class="form-row"><input type="date" name="date" required></div>
            <div class="form-row"><input type="time" name="start_time" required><input type="time" name="end_time" required style="margin-top:8px"></div>
            <div class="form-row"><input name="reason" placeholder="Reason"></div>
            <button class="btn outline" type="submit" <?php echo !$managedCourts ? 'disabled' : ''; ?>>Block Hours</button>
        </form></section>
    </div>
    <section class="panel" style="margin-top:16px"><h3>Manage Open-Play Sessions</h3><div class="table-wrap"><table class="table"><thead><tr><th>Session</th><th>Date and time</th><th>Slots</th><th>Status</th><th>Controls</th></tr></thead><tbody>
    <?php foreach ($managedOpenPlays as $managedPlay): ?><tr>
        <td><?php echo clean($managedPlay['title']); ?><br><span class="meta"><?php echo clean($managedPlay['venue_name']); ?></span></td>
        <td><?php echo clean(date('M j, Y', strtotime($managedPlay['play_date']))); ?><br><span class="meta"><?php echo clean(date('g:i A', strtotime($managedPlay['start_time']))); ?>–<?php echo clean(date('g:i A', strtotime($managedPlay['end_time']))); ?></span></td>
        <td><?php echo (int)$managedPlay['reserved_slots']; ?> / <?php echo (int)$managedPlay['capacity']; ?></td>
        <td><?php echo clean($managedPlay['status']); ?></td>
        <td><details><summary>Edit</summary><form method="post" class="session-edit-form">
            <input type="hidden" name="action" value="update_open_play"><input type="hidden" name="open_play_id" value="<?php echo (int)$managedPlay['id']; ?>">
            <label>Title<input name="title" value="<?php echo clean($managedPlay['title']); ?>" required></label>
            <label>Date<input type="date" name="date" min="<?php echo clean(date('Y-m-d')); ?>" value="<?php echo clean($managedPlay['play_date']); ?>" required></label>
            <label>Start<input type="time" name="start_time" value="<?php echo clean(substr($managedPlay['start_time'], 0, 5)); ?>" required></label>
            <label>End<input type="time" name="end_time" value="<?php echo clean(substr($managedPlay['end_time'], 0, 5)); ?>" required></label>
            <label>Capacity<input type="number" name="capacity" min="<?php echo max(1, (int)$managedPlay['reserved_slots']); ?>" value="<?php echo (int)$managedPlay['capacity']; ?>" required></label>
            <label>Fee<input type="number" name="fee" min="0" step="0.01" value="<?php echo clean((string)$managedPlay['fee']); ?>" required></label>
            <label>Skill<select name="skill"><?php foreach (['All Levels', 'Beginner', 'Intermediate', 'Advanced'] as $skill): ?><option <?php echo $managedPlay['skill_level'] === $skill ? 'selected' : ''; ?>><?php echo clean($skill); ?></option><?php endforeach; ?></select></label>
            <button class="btn green" type="submit">Save Changes</button>
        </form></details>
        <?php if ($managedPlay['status'] === 'Open'): ?><form method="post" class="inline-action"><input type="hidden" name="action" value="cancel_open_play"><input type="hidden" name="open_play_id" value="<?php echo (int)$managedPlay['id']; ?>"><button class="btn outline" type="submit">Cancel Session</button></form><?php endif; ?>
        <?php if ((int)$managedPlay['reserved_slots'] === 0): ?><form method="post" class="inline-action"><input type="hidden" name="action" value="delete_open_play"><input type="hidden" name="open_play_id" value="<?php echo (int)$managedPlay['id']; ?>"><button class="btn outline" type="submit">Delete</button></form><?php endif; ?></td>
    </tr><?php endforeach; ?>
    <?php if (!$managedOpenPlays): ?><tr><td colspan="5">No open-play sessions to manage.</td></tr><?php endif; ?>
    </tbody></table></div></section>
    <section class="panel" style="margin-top:16px"><h3>Manage Court Rentals</h3><div class="table-wrap"><table class="table"><thead><tr><th>Court</th><th>Date and time</th><th>Player</th><th>Receipt</th><th>Status / Controls</th></tr></thead><tbody>
    <?php foreach ($managerBookings as $booking): ?><tr><td><?php echo clean($booking['court_name']); ?></td><td><?php echo clean(date('M j, Y', strtotime($booking['slot_date']))); ?><br><?php echo clean(date('g:i A', strtotime($booking['start_time']))); ?></td><td><?php echo clean($booking['player_name']); ?></td><td><?php echo clean($booking['reference_code']); ?><br>₱<?php echo number_format((float)$booking['hourly_rate'], 2); ?></td><td><span class="tag"><?php echo clean($booking['status']); ?></span><?php if ($booking['status'] === 'Confirmed'): ?><form method="post" class="inline-action"><input type="hidden" name="action" value="cancel_booking"><input type="hidden" name="reference_code" value="<?php echo clean($booking['reference_code']); ?>"><button class="btn outline" type="submit">Cancel Rental</button></form><?php endif; ?></td></tr><?php endforeach; ?>
    <?php if (!$managerBookings): ?><tr><td colspan="5">No court rentals to manage.</td></tr><?php endif; ?>
    </tbody></table></div></section>
</main>

<?php elseif ($view === 'admin'): ?>
<?php
if (!$user || $user['role'] !== 'Admin') { redirect('dashboard'); }
$userCount = 0;
$venueCount = 0;
$courtCount = 0;
$allUsers = [];
if ($connect !== false) {
    $sql = 'SELECT COUNT(*) AS total FROM users';
    $result = sqlsrv_query($connect, $sql);
    if ($result === false) {
        die(print_r(sqlsrv_errors(), true));
    }
    $row = sqlsrv_fetch_array($result, SQLSRV_FETCH_ASSOC);
    if ($row === false) {
        die(print_r(sqlsrv_errors(), true));
    }
    $userCount = (int)$row['total'];

    $sql = 'SELECT COUNT(*) AS total FROM venues';
    $result = sqlsrv_query($connect, $sql);
    if ($result === false) {
        die(print_r(sqlsrv_errors(), true));
    }
    $row = sqlsrv_fetch_array($result, SQLSRV_FETCH_ASSOC);
    if ($row === false) {
        die(print_r(sqlsrv_errors(), true));
    }
    $venueCount = (int)$row['total'];

    $sql = 'SELECT COUNT(*) AS total FROM courts';
    $result = sqlsrv_query($connect, $sql);
    if ($result === false) {
        die(print_r(sqlsrv_errors(), true));
    }
    $row = sqlsrv_fetch_array($result, SQLSRV_FETCH_ASSOC);
    if ($row === false) {
        die(print_r(sqlsrv_errors(), true));
    }
    $courtCount = (int)$row['total'];

    $sql = 'SELECT u.id, u.name, u.email, u.is_banned, r.name AS role
            FROM users u
            JOIN roles r ON r.id = u.role_id
            ORDER BY u.name';
    $result = sqlsrv_query($connect, $sql);
    if ($result === false) {
        die(print_r(sqlsrv_errors(), true));
    }
    while ($row = sqlsrv_fetch_array($result, SQLSRV_FETCH_ASSOC)) {
        $allUsers[] = $row;
    }
}
?>
<main class="container"><div class="section-head"><h2>Admin Controls</h2></div><div class="stats"><div class="stat"><strong><?php echo $venueCount; ?></strong><span>Venues</span></div><div class="stat"><strong><?php echo $courtCount; ?></strong><span>Courts</span></div><div class="stat"><strong><?php echo $userCount; ?></strong><span>Users</span></div></div><div class="panel" style="background:white"><h3>User Management</h3><table class="table"><thead><tr><th>Name</th><th>Email</th><th>Role</th><th>Account status</th><th>Control</th></tr></thead><tbody><?php foreach ($allUsers as $adminUser): $isBanned = (bool)$adminUser['is_banned']; ?><tr><td><?php echo clean($adminUser['name']); ?></td><td><?php echo clean($adminUser['email']); ?></td><td><span class="tag"><?php echo clean($adminUser['role']); ?></span></td><td><span class="tag"><?php echo $isBanned ? 'Banned' : 'Active'; ?></span></td><td><?php if ($adminUser['role'] !== 'Admin'): ?><form method="post"><input type="hidden" name="action" value="<?php echo $isBanned ? 'unban_user' : 'ban_user'; ?>"><input type="hidden" name="user_id" value="<?php echo (int)$adminUser['id']; ?>"><button class="btn <?php echo $isBanned ? 'green' : 'outline'; ?>" type="submit"><?php echo $isBanned ? 'Unban' : 'Ban'; ?></button></form><?php else: ?><span class="meta">Protected</span><?php endif; ?></td></tr><?php endforeach; ?></tbody></table></div></main>
<?php endif; ?>

<footer>PLAYTOGETHER · Sports Hub and Community · 2026</footer>
</body>
</html>
