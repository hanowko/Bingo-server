// Shared by the HTTP route and the in-memory query tests.
module.exports = `SELECT
  c.id AS conversationId,
  c.created_at AS createdAt,

  (SELECT COUNT(*) FROM messages unread
    WHERE unread.conversation_id = c.id
      AND unread.id > COALESCE(read_state.last_id, 0)
      AND unread.sender_id <> cm.user_id) AS unreadCount,
  last_message.id AS lastId, last_message.body AS lastMessage,
  last_message.created_at AS lastMessageAt,

  peer_member.user_id AS peerUserId,
  peer_user.username AS peerUsername,
  peer_user.display_name AS peerDisplayName,
  peer_user.avatar_url AS peerAvatarUrl

FROM conversation_members cm

JOIN conversations c
  ON c.id = cm.conversation_id

LEFT JOIN chat_reads read_state
  ON read_state.chat = c.id AND read_state.reader = cm.user_id

LEFT JOIN messages last_message
  ON last_message.id = (
    SELECT m.id
    FROM messages m
    WHERE m.conversation_id = c.id ORDER BY m.id DESC LIMIT 1
  )

LEFT JOIN conversation_members peer_member
  ON peer_member.conversation_id = c.id
 AND peer_member.user_id <> cm.user_id

LEFT JOIN users peer_user
  ON peer_user.id = peer_member.user_id

WHERE cm.user_id = ?
  AND NOT EXISTS (SELECT 1 FROM chat_aliases a WHERE a.old_id=c.id)
ORDER BY
  COALESCE(last_message.created_at, c.created_at) DESC, last_message.id DESC, c.id DESC`;
